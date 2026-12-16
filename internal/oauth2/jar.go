package oauth2

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jwk"
	"go-auth/internal/jws"
)

// ExpandRequestObject cryptographically verifies a JAR (JWT-Secured
// Authorization Request) request object JWT against client.JWKS and extracts
// its authorization parameters (RFC 9101 section 6.2 and section 6.3,
// https://www.rfc-editor.org/rfc/rfc9101#section-6.2).
//
// issuer is the authorization server issuer identifier verified against the
// request object's "aud" claim when non-empty. Asymmetric algorithms only
// (RS*/ES*) are permitted; alg="none" is always rejected (RFC 8725).
func ExpandRequestObject(requestJWT string, client *Client, issuer string, now time.Time) (AuthorizeRequest, error) {
	if requestJWT == "" {
		return AuthorizeRequest{}, NewError(ErrInvalidRequest, "request is required")
	}
	if client == nil {
		return AuthorizeRequest{}, NewError(ErrInvalidClient, "unknown client")
	}
	if client.JWKS == nil || len(client.JWKS.Keys) == 0 {
		return AuthorizeRequest{}, NewError(ErrInvalidRequest, "client has no JWKS for request object verification")
	}

	// RFC 9101 section 6.2 (https://www.rfc-editor.org/rfc/rfc9101#section-6.2)
	// and RFC 8725: verify the request object signature with an explicit
	// asymmetric algorithm allowlist and the client's registered public JWKS.
	allowed := client.RequestObjectSigningAlgs
	if len(allowed) == 0 {
		allowed = []string{"RS256", "ES256", "RS384", "ES384", "RS512", "ES512"}
	}
	compact, err := jws.Verify(requestJWT, jws.VerifyOptions{
		Algorithms: jwa.AsymmetricRegistry(),
		Allowed:    allowed,
		KeyFunc:    jwksKeyFunc(client.JWKS),
	})
	if err != nil {
		return AuthorizeRequest{}, NewError(ErrInvalidRequest, "invalid request object")
	}

	var claims map[string]any
	if err := json.Unmarshal(compact.Payload, &claims); err != nil {
		return AuthorizeRequest{}, NewError(ErrInvalidRequest, "invalid request object claims")
	}

	iss, _ := claimString(claims, "iss")
	if iss != "" && iss != client.ID {
		return AuthorizeRequest{}, NewError(ErrInvalidRequest, "request object iss mismatch")
	}
	sub, _ := claimString(claims, "sub")
	if sub != "" && sub != client.ID {
		return AuthorizeRequest{}, NewError(ErrInvalidRequest, "request object sub mismatch")
	}
	if issuer != "" {
		if err := matchAudience(claims["aud"], issuer); err != nil {
			return AuthorizeRequest{}, NewError(ErrInvalidRequest, err.Error())
		}
	}
	if exp, ok := claimNumericDate(claims, "exp"); ok {
		if !now.Before(exp) {
			return AuthorizeRequest{}, NewError(ErrInvalidRequest, "request object expired")
		}
	} else {
		return AuthorizeRequest{}, NewError(ErrInvalidRequest, "request object exp is required")
	}

	out := AuthorizeRequest{
		ClientID: client.ID,
	}
	if v, ok := claimString(claims, "response_type"); ok {
		out.ResponseType = ResponseType(v)
	}
	if v, ok := claimString(claims, "redirect_uri"); ok {
		out.RedirectURI = v
	}
	if v, ok := claimString(claims, "scope"); ok {
		out.Scope = ParseScope(v)
	}
	if v, ok := claimString(claims, "state"); ok {
		out.State = v
	}
	if v, ok := claimString(claims, "nonce"); ok {
		out.Nonce = v
	}
	if v, ok := claimString(claims, "acr_values"); ok {
		out.ACRValues = ParseACRValues(v)
	}
	if v, ok := claimString(claims, "max_age"); ok {
		maxAge, set, errMax := ParseMaxAge(v)
		if errMax != nil {
			return AuthorizeRequest{}, errMax
		}
		if set {
			out.MaxAge = maxAge
			out.MaxAgeSet = true
		}
	} else if n, ok := claimNumericDate(claims, "max_age"); ok {
		// JAR may encode max_age as a JSON number.
		secs := int(n.Unix())
		if secs < 0 {
			return AuthorizeRequest{}, NewError(ErrInvalidRequest, "max_age must be a non-negative integer")
		}
		out.MaxAge = secs
		out.MaxAgeSet = true
	}
	if v, ok := claimString(claims, "code_challenge"); ok {
		out.CodeChallenge = v
	}
	if v, ok := claimString(claims, "code_challenge_method"); ok {
		out.CodeChallengeMethod = v
	}
	if v, ok := claimString(claims, "client_id"); ok && v != client.ID {
		return AuthorizeRequest{}, NewError(ErrInvalidRequest, "request object client_id mismatch")
	}
	if resources, ok := claimStringSlice(claims, "resource"); ok {
		out.Resources = resources
	}
	if raw, ok := claims["authorization_details"]; ok && raw != nil {
		b, err := json.Marshal(raw)
		if err != nil {
			return AuthorizeRequest{}, NewError(ErrInvalidAuthorizationDetails, "invalid authorization_details in request object")
		}
		details, err := ParseAuthorizationDetails(string(b))
		if err != nil {
			return AuthorizeRequest{}, err
		}
		out.AuthorizationDetails = details
	}
	return out, nil
}

// MergeJARRequest validates outer HTTP query/form parameters against those
// extracted from a verified JAR request object JWT
// (RFC 9101 section 5 and section 6.3, https://www.rfc-editor.org/rfc/rfc9101#section-6.3).
//
// RFC 9101 section 5 (https://www.rfc-editor.org/rfc/rfc9101#section-5):
//
//	"If this parameter is present in the authorization request, \"request_uri\"
//	MUST NOT be present."
//
// RFC 9101 section 6.3:
//
//	"The authorization server MUST only use the parameters in the Request
//	Object, even if the same parameter is provided in the query parameter."
//
// This AS enforces the stricter rule of rejecting requests that mix unsigned
// outer authorization parameters with a signed request object to prevent
// parameter confusion.
func MergeJARRequest(outer, fromJWT AuthorizeRequest) (AuthorizeRequest, error) {
	if outer.RequestURI != "" {
		return AuthorizeRequest{}, NewError(ErrInvalidRequest, "request and request_uri must not both be present")
	}
	if outer.ClientID != "" && outer.ClientID != fromJWT.ClientID {
		return AuthorizeRequest{}, NewError(ErrInvalidRequest, "client_id mismatch")
	}
	if outer.RedirectURI != "" || len(outer.Scope) > 0 || outer.State != "" || outer.Nonce != "" ||
		outer.CodeChallenge != "" || outer.CodeChallengeMethod != "" || len(outer.Resources) > 0 {
		return AuthorizeRequest{}, NewError(ErrInvalidRequest, "authorization parameters must not be mixed with request")
	}
	out := fromJWT
	if out.ClientID == "" {
		out.ClientID = outer.ClientID
	}
	return out, nil
}

func jwksKeyFunc(set *jwk.Set) jws.KeyFunc {
	return func(h jws.Header) (any, error) {
		if set == nil {
			return nil, fmt.Errorf("empty jwks")
		}
		var candidates []jwk.Key
		for _, k := range set.Keys {
			if h.KeyID != "" && k.KeyID != "" && k.KeyID != h.KeyID {
				continue
			}
			if k.Algorithm != "" && h.Algorithm != "" && k.Algorithm != h.Algorithm {
				continue
			}
			candidates = append(candidates, k)
		}
		if len(candidates) == 0 {
			return nil, fmt.Errorf("no matching jwk")
		}
		return candidates[0].PublicKey()
	}
}

func claimString(m map[string]any, name string) (string, bool) {
	v, ok := m[name]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func claimStringSlice(m map[string]any, name string) ([]string, bool) {
	v, ok := m[name]
	if !ok || v == nil {
		return nil, false
	}
	switch t := v.(type) {
	case string:
		return []string{t}, true
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			s, ok := x.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func claimNumericDate(m map[string]any, name string) (time.Time, bool) {
	v, ok := m[name]
	if !ok {
		return time.Time{}, false
	}
	switch n := v.(type) {
	case float64:
		return time.Unix(int64(n), 0).UTC(), true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return time.Time{}, false
		}
		return time.Unix(i, 0).UTC(), true
	default:
		return time.Time{}, false
	}
}

func matchAudience(aud any, issuer string) error {
	want := strings.TrimRight(issuer, "/")
	switch v := aud.(type) {
	case nil:
		return fmt.Errorf("request object aud is required")
	case string:
		if strings.TrimRight(v, "/") != want {
			return fmt.Errorf("request object aud mismatch")
		}
	case []any:
		for _, x := range v {
			s, ok := x.(string)
			if ok && strings.TrimRight(s, "/") == want {
				return nil
			}
		}
		return fmt.Errorf("request object aud mismatch")
	default:
		return fmt.Errorf("request object aud mismatch")
	}
	return nil
}
