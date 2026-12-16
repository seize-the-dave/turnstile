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

// ScopeOpenID is the required OpenID Connect scope value that triggers ID Token
// issuance (OpenID Connect Core 1.0 section 3.1.2.1,
// https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest).
const ScopeOpenID = "openid"

// IDTokenSigner signs OpenID Connect ID Tokens
// (OpenID Connect Core 1.0 section 2,
// https://openid.net/specs/openid-connect-core-1_0.html#IDToken).
// Implementations must be safe for concurrent use by multiple goroutines.
type IDTokenSigner interface {
	// SignIDToken serializes and signs claims as a compact JWS ID Token.
	SignIDToken(claims jwt.Claims) (compact string, err error)
}

// KeySetIDTokenSigner implements IDTokenSigner using a rotatable jwa.KeySet
// with JWS header typ="JWT" (OpenID Connect Core 1.0 section 2).
// Safe for concurrent use as long as the underlying Keys set is not mutated.
type KeySetIDTokenSigner struct {
	// Keys is the OP signing key set.
	Keys *jwa.KeySet
}

// SignIDToken signs claims as a compact JWS with typ="JWT"
// (OpenID Connect Core 1.0 section 2,
// https://openid.net/specs/openid-connect-core-1_0.html#IDToken).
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

// VerifyIDTokenHint verifies an id_token_hint presented to the RP-Initiated
// Logout endpoint (OpenID Connect RP-Initiated Logout 1.0 section 2,
// https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout).
//
// Signature, non-"none" algorithm (RFC 8725), issuer, and non-empty subject are
// enforced; expiration is intentionally not checked because OpenID Connect
// RP-Initiated Logout 1.0 section 2 allows expired ID Tokens to be accepted as
// logout hints (paraphrase). When expectedAud is non-empty, it must appear in
// the token's "aud" claim.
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
	// RFC 8725 (https://www.rfc-editor.org/rfc/rfc8725): reject unsecured JWTs
	// and non-JWT typed tokens (e.g. at+jwt) as ID Token hints.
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

// BuildIDTokenClaims constructs an OpenID Connect Core 1.0 section 2 ID Token
// claims set (https://openid.net/specs/openid-connect-core-1_0.html#IDToken).
//
// Optional claims included when non-empty/non-zero:
//   - "auth_time": end-user authentication timestamp (OIDC Core / RFC 9470 section 5)
//   - "nonce": client nonce echoed verbatim (OIDC Core section 3.1.2.1)
//   - "amr": normalized RFC 8176 authentication method references
//   - "acr": Authentication Context Class Reference (OIDC Core / RFC 9470)
//   - "sid": OP session identifier (OpenID Connect Front-Channel Logout 1.0 section 3)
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

// SessionIDFromClaims extracts the OpenID Connect "sid" (Session ID) claim from
// ID Token claims, returning "" if absent
// (OpenID Connect Front-Channel Logout 1.0 section 3,
// https://openid.net/specs/openid-connect-frontchannel-1_0.html#OPLogout).
func SessionIDFromClaims(claims jwt.Claims) string {
	if claims.Private == nil {
		return ""
	}
	sid, _ := claims.Private["sid"].(string)
	return strings.TrimSpace(sid)
}
