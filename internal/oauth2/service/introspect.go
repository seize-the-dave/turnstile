package service

import (
	"context"
	"fmt"

	"go-auth/internal/jws"
	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// Introspect validates a token introspection request and returns token metadata
// or {"active": false} per RFC 7662 section 2.1 and 2.2
// (https://www.rfc-editor.org/rfc/rfc7662#section-2.1).
//
// RFC 7662 section 2.1 requires the caller to authenticate so that
// unauthenticated parties cannot probe token validity (paraphrase). Opaque
// tokens are checked against TokenStore first; when JWTAccess is configured,
// compact JWS tokens that miss the opaque store are verified cryptographically
// per RFC 7515 / RFC 9068 and mapped to introspection claims including cnf
// (RFC 7800 / RFC 8705 / RFC 9449), acr, and auth_time (RFC 9470).
func (s *TokenService) Introspect(ctx context.Context, req oauth2.IntrospectRequest, basicClientID, basicClientSecret string) (oauth2.IntrospectionResult, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "TokenService.Introspect")
	defer span.End()

	if req.Token == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "token is required")
		recordSpanError(span, err)
		return oauth2.IntrospectionResult{Active: false}, err
	}
	hint := req.TokenTypeHint
	if hint != "" && hint != oauth2.TokenTypeHintAccessToken && hint != oauth2.TokenTypeHintRefreshToken {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "unsupported token_type_hint")
		recordSpanError(span, err)
		return oauth2.IntrospectionResult{Active: false}, err
	}

	// RFC 7662 section 2.1 (https://www.rfc-editor.org/rfc/rfc7662#section-2.1):
	// authenticate the requesting client or resource server before revealing
	// token state (paraphrase).
	authReq := oauth2.TokenRequest{ClientID: req.ClientID, ClientSecret: req.ClientSecret}
	client, err := s.authenticateClient(ctx, authReq, basicClientID, basicClientSecret)
	if err != nil {
		recordSpanError(span, err)
		return oauth2.IntrospectionResult{Active: false}, err
	}
	span.SetAttributes(attribute.String("client_id", client.ID))

	now := s.Clock.Now()
	result, err := s.Tokens.IntrospectToken(ctx, req.Token, hint, now)
	if err != nil {
		recordSpanError(span, err)
		return oauth2.IntrospectionResult{Active: false}, oauth2.NewError(oauth2.ErrServerError, "introspection failed")
	}
	if result.Active {
		span.SetAttributes(attribute.Bool("active", true))
		span.SetStatus(codes.Ok, "")
		return result, nil
	}

	// Opaque lookup missed; optionally verify a JWT access token (RFC 7515).
	if s.JWTAccess != nil && jws.LooksLikeCompact(req.Token) {
		tok, vErr := s.JWTAccess.Verify(req.Token)
		if vErr != nil {
			span.SetAttributes(attribute.Bool("active", false), attribute.String("jwt_verify", "failed"))
			span.SetStatus(codes.Ok, "")
			return oauth2.IntrospectionResult{Active: false}, nil
		}
		result = introspectionFromJWT(tok)
		span.SetAttributes(attribute.Bool("active", result.Active), attribute.String("token_format", "jwt"))
		span.SetStatus(codes.Ok, "")
		return result, nil
	}

	span.SetAttributes(attribute.Bool("active", false))
	span.SetStatus(codes.Ok, "")
	return result, nil
}

func introspectionFromJWT(tok *jwt.Token) oauth2.IntrospectionResult {
	if tok == nil {
		return oauth2.IntrospectionResult{Active: false}
	}
	c := tok.Claims
	tokenType := "Bearer"
	if c.Confirmation != nil && c.Confirmation.JKT != "" {
		tokenType = oauth2.TokenTypeDPoP
	}
	// Certificate-bound JWTs remain Bearer with cnf.x5t#S256 (RFC 8705).
	res := oauth2.IntrospectionResult{
		Active:       true,
		TokenType:    tokenType,
		Sub:          c.Subject,
		Username:     c.Subject,
		Confirmation: c.Confirmation,
	}
	if c.ExpiresAt != nil && !c.ExpiresAt.IsZero() {
		res.Exp = c.ExpiresAt.Unix()
	}
	if c.IssuedAt != nil && !c.IssuedAt.IsZero() {
		res.Iat = c.IssuedAt.Unix()
	}
	if scope, ok := stringClaim(c.Private, "scope"); ok {
		res.Scope = scope
	}
	if cid, ok := stringClaim(c.Private, "client_id"); ok {
		res.ClientID = cid
	}
	if acr, ok := stringClaim(c.Private, "acr"); ok {
		res.ACR = acr
	}
	if authTime, ok := int64Claim(c.Private, "auth_time"); ok {
		res.AuthTime = authTime
	}
	if len(c.Audience) > 0 {
		res.Aud = append([]string(nil), c.Audience...)
	}
	return res
}

func int64Claim(private map[string]any, name string) (int64, bool) {
	if private == nil {
		return 0, false
	}
	v, ok := private[name]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}

func stringClaim(private map[string]any, name string) (string, bool) {
	if private == nil {
		return "", false
	}
	v, ok := private[name]
	if !ok {
		return "", false
	}
	switch s := v.(type) {
	case string:
		return s, true
	default:
		return fmt.Sprint(s), true
	}
}
