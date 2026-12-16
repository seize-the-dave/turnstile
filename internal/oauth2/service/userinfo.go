package service

import (
	"context"

	"go-auth/internal/oauth2"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// UserInfoClaims represents the JSON object of claims returned by the OpenID
// Connect UserInfo Endpoint (OpenID Connect Core 1.0 section 5.3.2,
// https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse).
type UserInfoClaims map[string]any

// UserInfo validates a Bearer access token (opaque or JWT when JWTAccess is
// configured), verifies that the token carries the openid scope, and returns
// claims for the authenticated End-User including the required sub claim
// (OpenID Connect Core 1.0 section 5.3,
// https://openid.net/specs/openid-connect-core-1_0.html#UserInfo).
//
// OpenID Connect Core 1.0 section 5.3.2:
//
//	"The UserInfo Claims MUST be returned as the members of a JSON object
//	unless a signed or encrypted response was requested during Client
//	Registration."
func (s *TokenService) UserInfo(ctx context.Context, accessToken string) (UserInfoClaims, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "TokenService.UserInfo")
	defer span.End()

	if accessToken == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "access token is required")
		recordSpanError(span, err)
		return nil, err
	}
	res, err := s.Tokens.IntrospectToken(ctx, accessToken, oauth2.TokenTypeHintAccessToken, s.Clock.Now())
	if err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrServerError, "token lookup failed")
	}
	if !res.Active {
		if s.JWTAccess != nil {
			tok, errJWT := s.JWTAccess.Verify(accessToken)
			if errJWT == nil && tok != nil {
				sub := tok.Claims.Subject
				scopeStr, _ := tok.Claims.Private["scope"].(string)
				scope := oauth2.ParseScope(scopeStr)
				if !scope.Contains(oauth2.ScopeOpenID) {
					err := oauth2.NewError(oauth2.ErrInvalidToken, "openid scope required")
					recordSpanError(span, err)
					return nil, err
				}
				span.SetAttributes(attribute.String("sub", sub))
				span.SetStatus(codes.Ok, "")
				return UserInfoClaims{"sub": sub}, nil
			}
		}
		err := oauth2.NewError(oauth2.ErrInvalidToken, "invalid access token")
		recordSpanError(span, err)
		return nil, err
	}
	scope := oauth2.ParseScope(res.Scope)
	if !scope.Contains(oauth2.ScopeOpenID) {
		err := oauth2.NewError(oauth2.ErrInsufficientScope, "openid scope required")
		recordSpanError(span, err)
		return nil, err
	}
	sub := res.Sub
	if sub == "" {
		sub = res.Username
	}
	if sub == "" {
		err := oauth2.NewError(oauth2.ErrInvalidToken, "token has no subject")
		recordSpanError(span, err)
		return nil, err
	}
	out := UserInfoClaims{"sub": sub}
	span.SetAttributes(attribute.String("sub", sub))
	span.SetStatus(codes.Ok, "")
	return out, nil
}
