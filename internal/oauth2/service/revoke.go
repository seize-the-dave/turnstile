package service

import (
	"context"

	"go-auth/internal/oauth2"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// Revoke authenticates the requesting client and revokes the presented access
// or refresh token per RFC 7009 section 2.1 and 2.2
// (https://www.rfc-editor.org/rfc/rfc7009#section-2.1).
//
// RFC 7009 section 2.2:
//
//	"Note: invalid tokens do not cause an error response since the client
//	cannot handle such an error in a reasonable way. Moreover, the purpose
//	of the revocation request, invalidating the particular token, is
//	already achieved."
func (s *TokenService) Revoke(ctx context.Context, req oauth2.RevokeRequest, basicClientID, basicClientSecret string) error {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "TokenService.Revoke")
	defer span.End()

	if req.Token == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "token is required")
		recordSpanError(span, err)
		return err
	}
	hint := req.TokenTypeHint
	if hint != "" && hint != oauth2.TokenTypeHintAccessToken && hint != oauth2.TokenTypeHintRefreshToken {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "unsupported token_type_hint")
		recordSpanError(span, err)
		return err
	}

	// RFC 7009 section 2.1 (https://www.rfc-editor.org/rfc/rfc7009#section-2.1):
	// authenticate the client and pass its client_id to TokenStore.RevokeToken
	// so the store verifies that the token "was issued to the client making
	// the revocation request" before invalidating it.
	authReq := oauth2.TokenRequest{ClientID: req.ClientID, ClientSecret: req.ClientSecret}
	client, err := s.authenticateClient(ctx, authReq, basicClientID, basicClientSecret)
	if err != nil {
		recordSpanError(span, err)
		return err
	}
	span.SetAttributes(attribute.String("client_id", client.ID))

	if err := s.Tokens.RevokeToken(ctx, req.Token, hint, client.ID); err != nil {
		recordSpanError(span, err)
		return oauth2.NewError(oauth2.ErrServerError, "revocation failed")
	}
	span.SetStatus(codes.Ok, "")
	return nil
}
