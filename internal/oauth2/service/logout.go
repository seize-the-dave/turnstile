package service

import (
	"context"
	"net/url"
	"strings"

	"go-auth/internal/jwa"
	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// LogoutService implements OpenID Connect RP-Initiated Logout 1.0.
type LogoutService struct {
	Clients    oauth2.ClientStore
	Tokens     oauth2.TokenStore
	Keys       *jwa.KeySet
	Issuer     string
	Instrument *telemetry.Instrumentation
}

// Logout ends the OP session for the identified end-user and optionally returns a redirect URL.
// Without a real browser login session, logout revokes outstanding tokens for the subject.
func (s *LogoutService) Logout(ctx context.Context, req oauth2.LogoutRequest) (*oauth2.LogoutResult, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "LogoutService.Logout")
	defer span.End()

	clientID := strings.TrimSpace(req.ClientID)
	postLogout := strings.TrimSpace(req.PostLogoutRedirectURI)
	hint := strings.TrimSpace(req.IDTokenHint)
	state := req.State

	var subject string
	if hint != "" {
		tok, err := oauth2.VerifyIDTokenHint(hint, s.Keys, s.Issuer, clientID)
		if err != nil {
			errObj := oauth2.NewError(oauth2.ErrInvalidRequest, "invalid id_token_hint")
			recordSpanError(span, errObj)
			return nil, errObj
		}
		subject = tok.Claims.Subject
		if clientID == "" {
			if len(tok.Claims.Audience) == 0 {
				errObj := oauth2.NewError(oauth2.ErrInvalidRequest, "id_token_hint missing aud")
				recordSpanError(span, errObj)
				return nil, errObj
			}
			clientID = tok.Claims.Audience[0]
		} else if !tok.Claims.Audience.Contains(clientID) {
			errObj := oauth2.NewError(oauth2.ErrInvalidRequest, "client_id does not match id_token_hint audience")
			recordSpanError(span, errObj)
			return nil, errObj
		}
		span.SetAttributes(
			attribute.String("client_id", clientID),
			attribute.String("subject", subject),
		)
	}

	if postLogout != "" {
		if clientID == "" {
			errObj := oauth2.NewError(oauth2.ErrInvalidRequest, "client_id or id_token_hint required with post_logout_redirect_uri")
			recordSpanError(span, errObj)
			return nil, errObj
		}
		client, err := s.Clients.GetClient(ctx, clientID)
		if err != nil {
			errObj := oauth2.NewError(oauth2.ErrInvalidRequest, "unknown client")
			recordSpanError(span, errObj)
			return nil, errObj
		}
		if !client.AllowsPostLogoutRedirectURI(postLogout) {
			errObj := oauth2.NewError(oauth2.ErrInvalidRequest, "post_logout_redirect_uri is not registered")
			recordSpanError(span, errObj)
			return nil, errObj
		}
	}

	if subject != "" {
		if err := s.Tokens.RevokeByResourceOwner(ctx, subject, ""); err != nil {
			errObj := oauth2.NewError(oauth2.ErrServerError, "logout failed")
			recordSpanError(span, errObj)
			return nil, errObj
		}
	}

	result := &oauth2.LogoutResult{
		Subject:  subject,
		ClientID: clientID,
	}
	if postLogout != "" {
		loc, err := buildLogoutRedirect(postLogout, state)
		if err != nil {
			errObj := oauth2.NewError(oauth2.ErrInvalidRequest, "invalid post_logout_redirect_uri")
			recordSpanError(span, errObj)
			return nil, errObj
		}
		result.RedirectURI = loc
	}
	span.SetStatus(codes.Ok, "")
	return result, nil
}

func buildLogoutRedirect(redirectURI, state string) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil || !u.IsAbs() {
		return "", oauth2.NewError(oauth2.ErrInvalidRequest, "invalid post_logout_redirect_uri")
	}
	q := u.Query()
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (s *LogoutService) tracer() telemetry.Tracer {
	if s.Instrument != nil {
		return s.Instrument.Tracer
	}
	return telemetry.NopTracer{}
}
