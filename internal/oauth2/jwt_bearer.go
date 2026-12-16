package oauth2

import (
	"context"
	"encoding/json"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jwk"
	"go-auth/internal/jws"
)

// JWTBearerGrantProfile implements AssertionProfile for JWT bearer
// authorization grants (RFC 7523 section 2.1,
// https://www.rfc-editor.org/rfc/rfc7523#section-2.1).
// Safe for concurrent use once TrustedIssuers and AllowedAlgs are configured.
type JWTBearerGrantProfile struct {
	// TrustedIssuers maps assertion "iss" values to their verifying public JWKS.
	TrustedIssuers map[string]*jwk.Set
	// AllowedAlgs restricts accepted asymmetric JWS algorithms; defaults to RS*/ES*.
	AllowedAlgs []string
}

// Type returns GrantTypeJWTBearer (RFC 7523 section 2.1).
func (p *JWTBearerGrantProfile) Type() string { return string(GrantTypeJWTBearer) }

// Verify verifies a JWT bearer authorization grant assertion against the
// trusted issuer's JWKS and returns normalized AssertionClaims
// (RFC 7523 section 2.1 and section 3, https://www.rfc-editor.org/rfc/rfc7523#section-3).
func (p *JWTBearerGrantProfile) Verify(assertion string, purpose AssertionPurpose) (AssertionClaims, error) {
	if purpose != AssertionForGrant {
		return AssertionClaims{}, NewError(ErrInvalidGrant, "jwt-bearer profile is for authorization grants")
	}
	return p.verifyJWT(assertion, ErrInvalidGrant)
}

func (p *JWTBearerGrantProfile) verifyJWT(assertion string, failCode ErrorCode) (AssertionClaims, error) {
	if p == nil || len(p.TrustedIssuers) == 0 {
		return AssertionClaims{}, NewError(failCode, "no trusted JWT bearer issuers configured")
	}
	allowed := p.AllowedAlgs
	if len(allowed) == 0 {
		allowed = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}
	}

	iss, err := peekJWTIssuer(assertion)
	if err != nil {
		return AssertionClaims{}, NewError(failCode, "invalid assertion")
	}
	set, ok := p.TrustedIssuers[iss]
	if !ok || set == nil || len(set.Keys) == 0 {
		return AssertionClaims{}, NewError(failCode, "untrusted assertion issuer")
	}

	// RFC 7523 section 3 / RFC 8725: verify signature with an explicit asymmetric
	// algorithm allowlist (never alg="none") against the trusted issuer's JWKS.
	compact, err := jws.Verify(assertion, jws.VerifyOptions{
		Algorithms: jwa.AsymmetricRegistry(),
		Allowed:    allowed,
		KeyFunc:    jwksKeyFunc(set),
	})
	if err != nil {
		return AssertionClaims{}, NewError(failCode, "invalid assertion signature")
	}
	return claimsFromJWTPayload(compact.Payload, failCode)
}

// ClientAssertionJWTProfile implements AssertionProfile for private_key_jwt
// client authentication assertions (RFC 7523 section 2.2,
// https://www.rfc-editor.org/rfc/rfc7523#section-2.2; RFC 10070, see ARCHITECTURE.md).
// The JWT "iss" must match the client_id registered in Clients.
// Safe for concurrent use when Clients is safe for concurrent use.
type ClientAssertionJWTProfile struct {
	// Clients resolves the authenticating client and its registered public JWKS.
	Clients ClientStore
	// AllowedAlgs restricts accepted asymmetric JWS algorithms; defaults to the
	// client's RequestObjectSigningAlgs or RS*/ES*.
	AllowedAlgs []string
}

// Type returns ClientAssertionTypeJWTBearer (RFC 7523 section 2.2).
func (p *ClientAssertionJWTProfile) Type() string { return ClientAssertionTypeJWTBearer }

// Verify verifies a private_key_jwt client authentication assertion using the
// client's registered JWKS and enforces RFC 10070 "typ" header checks
// (RFC 7523 section 2.2 and section 3; RFC 10070, see ARCHITECTURE.md).
func (p *ClientAssertionJWTProfile) Verify(assertion string, purpose AssertionPurpose) (AssertionClaims, error) {
	if purpose != AssertionForClientAuth {
		return AssertionClaims{}, NewError(ErrInvalidClient, "jwt-bearer client assertion profile is for client authentication")
	}
	if p == nil || p.Clients == nil {
		return AssertionClaims{}, NewError(ErrInvalidClient, "client assertion profile not configured")
	}
	iss, err := peekJWTIssuer(assertion)
	if err != nil || iss == "" {
		return AssertionClaims{}, NewError(ErrInvalidClient, "invalid client assertion")
	}
	client, err := p.Clients.GetClient(context.Background(), iss)
	if err != nil || client == nil {
		return AssertionClaims{}, NewError(ErrInvalidClient, "unknown client assertion issuer")
	}
	if client.JWKS == nil || len(client.JWKS.Keys) == 0 {
		return AssertionClaims{}, NewError(ErrInvalidClient, "client has no JWKS for assertion verification")
	}
	allowed := p.AllowedAlgs
	if len(allowed) == 0 {
		allowed = client.RequestObjectSigningAlgs
	}
	if len(allowed) == 0 {
		allowed = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}
	}
	compact, err := jws.Verify(assertion, jws.VerifyOptions{
		Algorithms: jwa.AsymmetricRegistry(),
		Allowed:    allowed,
		KeyFunc:    jwksKeyFunc(client.JWKS),
	})
	if err != nil {
		return AssertionClaims{}, NewError(ErrInvalidClient, "invalid client assertion signature")
	}
	// RFC 10070 (paraphrase, see ARCHITECTURE.md): client authentication JWTs
	// should carry typ="client-authentication+jwt"; missing typ and legacy "JWT"
	// remain accepted for compatibility, while incompatible types (e.g. at+jwt)
	// are rejected to prevent cross-JWT confusion (RFC 8725).
	if typ := compact.Header.Type; typ != "" && typ != ClientAuthenticationJWTType && typ != "JWT" {
		return AssertionClaims{}, NewError(ErrInvalidClient, "unexpected client assertion typ")
	}
	return claimsFromJWTPayload(compact.Payload, ErrInvalidClient)
}

func peekJWTIssuer(assertion string) (string, error) {
	c, err := jws.ParseCompact(assertion)
	if err != nil {
		return "", err
	}
	var m map[string]any
	if err := json.Unmarshal(c.Payload, &m); err != nil {
		return "", err
	}
	iss, _ := m["iss"].(string)
	return iss, nil
}

func claimsFromJWTPayload(payload []byte, failCode ErrorCode) (AssertionClaims, error) {
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return AssertionClaims{}, NewError(failCode, "invalid assertion claims")
	}
	out := AssertionClaims{Extra: map[string]any{}}
	if v, ok := m["iss"].(string); ok {
		out.Issuer = v
	}
	if v, ok := m["sub"].(string); ok {
		out.Subject = v
	}
	if v, ok := m["jti"].(string); ok {
		out.ID = v
	}
	out.Audience = audienceFromClaim(m["aud"])
	if t, ok := unixClaim(m["exp"]); ok {
		out.ExpiresAt = t
	}
	if t, ok := unixClaim(m["nbf"]); ok {
		out.NotBefore = t
	}
	if t, ok := unixClaim(m["iat"]); ok {
		out.IssuedAt = t
	}
	for k, v := range m {
		switch k {
		case "iss", "sub", "aud", "exp", "nbf", "iat", "jti":
			continue
		default:
			out.Extra[k] = v
		}
	}
	if len(out.Extra) == 0 {
		out.Extra = nil
	}
	return out, nil
}

func audienceFromClaim(v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			s, ok := x.(string)
			if ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func unixClaim(v any) (time.Time, bool) {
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

// NewDefaultAssertionRegistry constructs an AssertionRegistry pre-populated
// with JWTBearerGrantProfile (when trustedGrantIssuers is non-empty) and
// ClientAssertionJWTProfile (when clients is non-nil)
// (RFC 7521 / RFC 7523, https://www.rfc-editor.org/rfc/rfc7523).
func NewDefaultAssertionRegistry(clients ClientStore, trustedGrantIssuers map[string]*jwk.Set) *AssertionRegistry {
	r := NewAssertionRegistry()
	if len(trustedGrantIssuers) > 0 {
		_ = r.Register(&JWTBearerGrantProfile{TrustedIssuers: trustedGrantIssuers})
	}
	if clients != nil {
		_ = r.Register(&ClientAssertionJWTProfile{Clients: clients})
	}
	return r
}
