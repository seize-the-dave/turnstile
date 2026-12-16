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

// AccessTokenJWTSigner signs RFC 9068 JWT access tokens
// (https://www.rfc-editor.org/rfc/rfc9068#section-2.1).
// Implementations must be safe for concurrent use by multiple goroutines.
type AccessTokenJWTSigner interface {
	// SignAccessToken serializes and signs claims as a compact JWS with
	// typ="at+jwt".
	SignAccessToken(claims jwt.Claims) (compact string, err error)
}

// KeySetAccessTokenSigner implements AccessTokenJWTSigner using a rotatable
// jwa.KeySet and the explicit typ="at+jwt" header parameter.
//
// RFC 9068 section 2.1 (https://www.rfc-editor.org/rfc/rfc9068#section-2.1):
//
//	"JWT access tokens MUST be signed."
//	"JWT access tokens MUST NOT use \"none\" as the signing algorithm."
//	"Therefore, the \"typ\" value used SHOULD be \"at+jwt\"."
//
// Safe for concurrent use as long as the underlying Keys set is not mutated.
type KeySetAccessTokenSigner struct {
	// Keys is the signing key set used to sign access token JWTs.
	Keys *jwa.KeySet
}

// SignAccessToken signs claims as a compact JWS with typ="at+jwt"
// (RFC 9068 section 2.1, https://www.rfc-editor.org/rfc/rfc9068#section-2.1).
func (s KeySetAccessTokenSigner) SignAccessToken(claims jwt.Claims) (string, error) {
	if s.Keys == nil {
		return "", fmt.Errorf("oauth2: access token key set is nil")
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("oauth2: encode access token claims: %w", err)
	}
	return s.Keys.SignCompact(jws.Header{Type: jwt.HeaderTypeAccessToken}, payload)
}

// KeySetJWTVerifier implements JWTVerifier by verifying compact JWT access
// tokens against a jwa.KeySet and applying RFC 9068 section 4 and RFC 8725
// validation rules (https://www.rfc-editor.org/rfc/rfc9068#section-4;
// https://www.rfc-editor.org/rfc/rfc8725).
// Safe for concurrent use as long as Keys and Validate are not mutated.
type KeySetJWTVerifier struct {
	// Keys holds the public/verification keys published by the authorization server.
	Keys *jwa.KeySet
	// Validate configures claim checks (issuer, audience, clock skew, etc.).
	Validate jwt.ValidateOptions
}

// Verify parses, verifies the signature of, and validates claims on a compact
// JWT access token (RFC 9068 section 4, https://www.rfc-editor.org/rfc/rfc9068#section-4).
func (v *KeySetJWTVerifier) Verify(token string) (*jwt.Token, error) {
	if v == nil || v.Keys == nil {
		return nil, jwt.ErrInvalidToken
	}
	tok, err := jwt.ParseAndVerify(token, v.Keys.VerifyOptions())
	if err != nil {
		return nil, err
	}
	// RFC 9068 section 2.1 (https://www.rfc-editor.org/rfc/rfc9068#section-2.1)
	// and RFC 8725 (https://www.rfc-editor.org/rfc/rfc8725):
	//
	//	"JWT access tokens MUST NOT use \"none\" as the signing algorithm."
	opts := v.Validate
	opts.RejectUnsecured = true
	if err := tok.Validate(opts); err != nil {
		return nil, err
	}
	// RFC 9068 section 2.1 / RFC 9701 section 7.2 / RFC 8725 section 3.11:
	// Explicitly discriminate typ so token-introspection+jwt or other typed JWTs
	// cannot be substituted for access tokens (paraphrase).
	if typ := tok.Header.Type; typ != "" && typ != jwt.HeaderTypeAccessToken && typ != jwt.HeaderTypeJWT {
		return nil, fmt.Errorf("%w: unexpected typ %q", jwt.ErrInvalidToken, typ)
	}
	return tok, nil
}

// BuildAccessTokenClaims constructs an RFC 9068 section 2.2 JWT access token
// claims set (https://www.rfc-editor.org/rfc/rfc9068#section-2.2).
//
// Audience selection follows RFC 8707 section 2 (https://www.rfc-editor.org/rfc/rfc8707#section-2)
// and RFC 9068 section 3 and section 5 (https://www.rfc-editor.org/rfc/rfc9068#section-5):
// resources become "aud" when non-empty; otherwise client.AccessTokenAudiences
// or issuer is used as the default resource indicator.
//
// auth carries optional RFC 9470 section 6.1 authentication event claims
// ("auth_time" and "acr", https://www.rfc-editor.org/rfc/rfc9470#section-6.1).
func BuildAccessTokenClaims(issuer string, client *Client, scope Scope, subject string, resources []string, now time.Time, expires time.Time, jti string, auth AuthEvent) jwt.Claims {
	aud := append([]string(nil), resources...)
	if len(aud) == 0 {
		aud = append([]string(nil), client.AccessTokenAudiences...)
	}
	if len(aud) == 0 && issuer != "" {
		aud = []string{issuer}
	}
	sub := subject
	if sub == "" {
		sub = client.ID
	}
	private := map[string]any{
		"client_id": client.ID,
		"scope":     scope.String(),
	}
	if !auth.AuthTime.IsZero() {
		private["auth_time"] = auth.AuthTime.UTC().Unix()
	}
	if acr := strings.TrimSpace(auth.ACR); acr != "" {
		private["acr"] = acr
	}
	return jwt.Claims{
		Issuer:    issuer,
		Subject:   sub,
		Audience:  jwt.Audience(aud),
		ExpiresAt: jwt.NewNumericDate(expires),
		IssuedAt:  jwt.NewNumericDate(now),
		ID:        jti,
		Private:   private,
	}
}
