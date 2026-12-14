package oauth2

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jws"
	"go-auth/internal/jwt"
)

// ScopeOpenID is the OpenID Connect scope that requests an ID Token.
const ScopeOpenID = "openid"

// IDTokenSigner signs OpenID Connect ID Tokens.
type IDTokenSigner interface {
	SignIDToken(claims jwt.Claims) (compact string, err error)
}

// KeySetIDTokenSigner signs ID Tokens with typ=JWT.
type KeySetIDTokenSigner struct {
	Keys *jwa.KeySet
}

// SignIDToken implements IDTokenSigner.
func (s KeySetIDTokenSigner) SignIDToken(claims jwt.Claims) (string, error) {
	if s.Keys == nil {
		return "", fmt.Errorf("oauth2: id token key set is nil")
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("oauth2: encode id token claims: %w", err)
	}
	return s.Keys.SignCompact(jws.Header{Type: jwt.HeaderTypeJWT}, payload)
}

// VerifyIDTokenHint verifies an id_token_hint for RP-Initiated Logout.
// Signature and issuer are required; expiration is intentionally not enforced
// (OpenID Connect RP-Initiated Logout 1.0 allows expired ID Tokens as hints).
// When expectedAud is non-empty it must appear in the token audience.
func VerifyIDTokenHint(compact string, keys *jwa.KeySet, issuer, expectedAud string) (*jwt.Token, error) {
	if keys == nil {
		return nil, fmt.Errorf("%w: key set is nil", jwt.ErrInvalidToken)
	}
	compact = strings.TrimSpace(compact)
	if compact == "" {
		return nil, fmt.Errorf("%w: empty id_token_hint", jwt.ErrInvalidToken)
	}
	tok, err := jwt.ParseAndVerify(compact, keys.VerifyOptions())
	if err != nil {
		return nil, err
	}
	if tok.Header.Algorithm == jwt.AlgorithmNone {
		return nil, jwt.ErrUnsecuredRejected
	}
	if typ := tok.Header.Type; typ != "" && typ != jwt.HeaderTypeJWT {
		return nil, fmt.Errorf("%w: unexpected typ %q", jwt.ErrInvalidToken, typ)
	}
	wantIss := strings.TrimRight(strings.TrimSpace(issuer), "/")
	gotIss := strings.TrimRight(tok.Claims.Issuer, "/")
	if wantIss == "" || gotIss != wantIss {
		return nil, fmt.Errorf("%w: got %q want %q", jwt.ErrInvalidIssuer, tok.Claims.Issuer, issuer)
	}
	if strings.TrimSpace(tok.Claims.Subject) == "" {
		return nil, fmt.Errorf("%w: missing sub", jwt.ErrInvalidSubject)
	}
	if expectedAud != "" && !tok.Claims.Audience.Contains(expectedAud) {
		return nil, fmt.Errorf("%w: missing %q", jwt.ErrInvalidAudience, expectedAud)
	}
	return tok, nil
}

// BuildIDTokenClaims constructs OpenID Connect Core ID Token claims.
// amr values are normalized before inclusion (RFC 8176 / OIDC Core).
// acr is included when non-empty (OIDC / RFC 9470).
// sid is included when non-empty (OIDC Front-Channel Logout / Session Management).
func BuildIDTokenClaims(issuer, clientID, subject, nonce string, authTime, now, expires time.Time, amr []string, acr, sid string) jwt.Claims {
	claims := jwt.Claims{
		Issuer:    issuer,
		Subject:   subject,
		Audience:  jwt.Audience{clientID},
		ExpiresAt: jwt.NewNumericDate(expires),
		IssuedAt:  jwt.NewNumericDate(now),
		Private:   map[string]any{},
	}
	if !authTime.IsZero() {
		claims.Private["auth_time"] = authTime.UTC().Unix()
	}
	if nonce != "" {
		claims.Private["nonce"] = nonce
	}
	if normalized := NormalizeAMR(amr); len(normalized) > 0 {
		claims.Private["amr"] = normalized
	}
	if acr = strings.TrimSpace(acr); acr != "" {
		claims.Private["acr"] = acr
	}
	if sid = strings.TrimSpace(sid); sid != "" {
		claims.Private["sid"] = sid
	}
	return claims
}

// SessionIDFromClaims returns the OIDC sid claim from ID Token claims, if present.
func SessionIDFromClaims(claims jwt.Claims) string {
	if claims.Private == nil {
		return ""
	}
	sid, _ := claims.Private["sid"].(string)
	return strings.TrimSpace(sid)
}
