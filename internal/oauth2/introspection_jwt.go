package oauth2

import (
	"encoding/json"
	"fmt"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jws"
	"go-auth/internal/jwt"
)

// MediaTypeTokenIntrospectionJWT is the HTTP Accept and Content-Type media type
// for JWT-encoded token introspection responses
// (RFC 9701 section 5, https://www.rfc-editor.org/rfc/rfc9701#section-5).
const MediaTypeTokenIntrospectionJWT = "application/token-introspection+jwt"

// IntrospectionJWTClaims represents the top-level JWT claims set of an RFC 9701
// introspection response (RFC 9701 section 5, https://www.rfc-editor.org/rfc/rfc9701#section-5).
//
// RFC 9701 section 5:
//
//	"The separation of the introspection response members into a dedicated
//	JSON object containing a JWT claim is intended to prevent conflict and
//	confusion with top-level JWT claims that may bear the same name."
type IntrospectionJWTClaims struct {
	// Issuer is the authorization server's issuer URL ("iss").
	Issuer string `json:"iss"`
	// Audience identifies the requesting resource server ("aud").
	Audience string `json:"aud"`
	// IssuedAt is the timestamp when the introspection response JWT was minted ("iat").
	IssuedAt *jwt.NumericDate `json:"iat"`
	// TokenIntrospection is the nested RFC 7662 section 2.2 introspection object.
	TokenIntrospection map[string]any `json:"token_introspection"`
}

// MarshalJSON encodes IntrospectionJWTClaims into its RFC 9701 JSON claims object.
func (c IntrospectionJWTClaims) MarshalJSON() ([]byte, error) {
	m := map[string]any{
		"iss":                 c.Issuer,
		"aud":                 c.Audience,
		"token_introspection": c.TokenIntrospection,
	}
	if c.IssuedAt != nil {
		m["iat"] = c.IssuedAt
	}
	return json.Marshal(m)
}

// BuildTokenIntrospectionObject converts r into the nested
// "token_introspection" JSON object (RFC 9701 section 5,
// https://www.rfc-editor.org/rfc/rfc9701#section-5; RFC 7662 section 2.2).
//
// RFC 9701 section 5:
//
//	"the authorization server MUST set the value of the active member in the
//	token_introspection claim to false and MUST NOT include other members."
func BuildTokenIntrospectionObject(r IntrospectionResult) map[string]any {
	if !r.Active {
		return map[string]any{"active": false}
	}
	out := map[string]any{"active": true}
	if r.Scope != "" {
		out["scope"] = r.Scope
	}
	if r.ClientID != "" {
		out["client_id"] = r.ClientID
	}
	if r.Username != "" {
		out["username"] = r.Username
	}
	if r.Sub != "" {
		out["sub"] = r.Sub
	}
	if len(r.Aud) == 1 {
		out["aud"] = r.Aud[0]
	} else if len(r.Aud) > 1 {
		out["aud"] = r.Aud
	}
	if r.TokenType != "" {
		out["token_type"] = r.TokenType
	}
	if r.Exp != 0 {
		out["exp"] = r.Exp
	}
	if r.Iat != 0 {
		out["iat"] = r.Iat
	}
	if r.AuthTime != 0 {
		out["auth_time"] = r.AuthTime
	}
	if r.ACR != "" {
		out["acr"] = r.ACR
	}
	if r.Confirmation != nil && !r.Confirmation.Empty() {
		out["cnf"] = r.Confirmation
	}
	if len(r.AuthorizationDetails) > 0 {
		out["authorization_details"] = r.AuthorizationDetails
	}
	if len(r.Act) > 0 {
		out["act"] = r.Act
	}
	return out
}

// SignTokenIntrospectionJWT signs result as a compact JWS with header
// typ="token-introspection+jwt" (RFC 9701 section 5,
// https://www.rfc-editor.org/rfc/rfc9701#section-5).
//
// RFC 9701 section 5:
//
//	"set the Content-Type HTTP header field to
//	\"application/token-introspection+jwt\" and the JWT typ (\"type\") header
//	parameter to \"token-introspection+jwt\"."
func SignTokenIntrospectionJWT(keys *jwa.KeySet, issuer, audience string, now time.Time, result IntrospectionResult) (string, error) {
	if keys == nil {
		return "", fmt.Errorf("oauth2: signing keys required for JWT introspection response")
	}
	if issuer == "" || audience == "" {
		return "", fmt.Errorf("oauth2: issuer and audience are required for JWT introspection response")
	}
	claims := IntrospectionJWTClaims{
		Issuer:             issuer,
		Audience:           audience,
		IssuedAt:           jwt.NewNumericDate(now),
		TokenIntrospection: BuildTokenIntrospectionObject(result),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("oauth2: encode introspection jwt: %w", err)
	}
	return keys.SignCompact(jws.Header{Type: jwt.HeaderTypeTokenIntrospection}, payload)
}
