package service

import (
	"context"
	"strings"

	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// tokenExchange handles the OAuth 2.0 Token Exchange grant type
// (urn:ietf:params:oauth:grant-type:token-exchange) per RFC 8693 section 2.1
// and 2.2 (https://www.rfc-editor.org/rfc/rfc8693#section-2.1).
//
// It validates subject_token (and optional actor_token for delegation), narrows
// scope and target audiences/resources, emits an RFC 8693 section 4.1 "act"
// claim on issued JWTs when an actor_token is present, and sets
// issued_token_type in the response.
func (s *TokenService) tokenExchange(ctx context.Context, span telemetry.Span, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.TokenResponse, error) {
	client, err := s.authenticateClient(ctx, req, basicID, basicSecret)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsGrant(oauth2.GrantTypeTokenExchange) {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "grant not allowed")
		recordSpanError(span, err)
		return nil, err
	}
	if req.SubjectToken == "" || req.SubjectTokenType == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "subject_token and subject_token_type are required")
		recordSpanError(span, err)
		return nil, err
	}
	// RFC 8693 section 2.1 (https://www.rfc-editor.org/rfc/rfc8693#section-2.1):
	//
	//	"This is REQUIRED when the "actor_token" parameter is present in the
	//	request but MUST NOT be included otherwise."
	if (req.ActorToken == "") != (req.ActorTokenType == "") {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "actor_token and actor_token_type must both be present or both omitted")
		recordSpanError(span, err)
		return nil, err
	}

	requestedType := oauth2.NormalizeRequestedTokenType(req.RequestedTokenType)
	if !supportedRequestedTokenType(requestedType) {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "unsupported requested_token_type")
		recordSpanError(span, err)
		return nil, err
	}

	subject, err := s.validateExchangeToken(ctx, req.SubjectToken, req.SubjectTokenType)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	actorSubject := ""
	if req.ActorToken != "" {
		actor, errActor := s.validateExchangeToken(ctx, req.ActorToken, req.ActorTokenType)
		if errActor != nil {
			recordSpanError(span, errActor)
			return nil, errActor
		}
		actorSubject = actor.Subject
	}

	// Prevent privilege escalation: exchanged tokens cannot carry scopes beyond
	// what was granted to the subject_token or allowed for the requesting client
	// (RFC 8693 section 2.1, https://www.rfc-editor.org/rfc/rfc8693#section-2.1).
	scope := req.Scope
	if len(scope) == 0 {
		scope = subject.Scope
	} else {
		if !subject.Scope.ContainsAll(scope) {
			err := oauth2.NewError(oauth2.ErrInvalidScope, "requested scope exceeds subject token scope")
			recordSpanError(span, err)
			return nil, err
		}
		if !client.AllowsScope(scope) {
			err := oauth2.NewError(oauth2.ErrInvalidScope, "invalid scope")
			recordSpanError(span, err)
			return nil, err
		}
	}

	resources, err := resolveTokenExchangeTargets(client, subject.Resources, req.Resources, req.Audiences)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	issueClient := client
	if requestedType == oauth2.TokenTypeJWT {
		if s.AccessJWT == nil {
			err := oauth2.NewError(oauth2.ErrInvalidRequest, "JWT issuance is not configured")
			recordSpanError(span, err)
			return nil, err
		}
		cloned := *client
		cloned.AccessTokenFormat = oauth2.AccessTokenFormatJWT
		issueClient = &cloned
	}

	resp, _, _, err := s.issueTokens(ctx, issueClient, scope, subject.Subject, resources, false, req.DPoP, req.ClientCertificate, nil, actorSubject, oauth2.AuthEvent{})
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	resp.IssuedTokenType = requestedType
	if requestedType == oauth2.TokenTypeAccessToken {
		resp.IssuedTokenType = oauth2.TokenTypeAccessToken
	}
	s.recordTokenMetric(ctx, string(oauth2.GrantTypeTokenExchange), true)
	span.SetAttributes(
		attribute.String("client_id", client.ID),
		attribute.String("subject", subject.Subject),
		attribute.String("issued_token_type", resp.IssuedTokenType),
	)
	span.SetStatus(codes.Ok, "")
	return resp, nil
}

type exchangeTokenInfo struct {
	Subject   string
	Scope     oauth2.Scope
	Resources []string
}

func (s *TokenService) validateExchangeToken(ctx context.Context, token, tokenType string) (exchangeTokenInfo, error) {
	fail := func(desc string) (exchangeTokenInfo, error) {
		return exchangeTokenInfo{}, oauth2.NewError(oauth2.ErrInvalidRequest, desc)
	}
	switch tokenType {
	case oauth2.TokenTypeAccessToken, oauth2.TokenTypeRefreshToken:
		hint := oauth2.TokenTypeHintAccessToken
		if tokenType == oauth2.TokenTypeRefreshToken {
			hint = oauth2.TokenTypeHintRefreshToken
		}
		res, err := s.Tokens.IntrospectToken(ctx, token, hint, s.Clock.Now())
		if err != nil {
			return fail("subject/actor token validation failed")
		}
		if !res.Active {
			return fail("subject/actor token is inactive")
		}
		sub := res.Sub
		if sub == "" {
			sub = res.Username
		}
		if sub == "" {
			sub = res.ClientID
		}
		if sub == "" {
			return fail("subject/actor token missing subject")
		}
		return exchangeTokenInfo{
			Subject:   sub,
			Scope:     oauth2.ParseScope(res.Scope),
			Resources: append([]string(nil), res.Aud...),
		}, nil
	case oauth2.TokenTypeJWT:
		if s.JWTAccess == nil {
			return fail("JWT subject/actor tokens are not configured")
		}
		tok, err := s.JWTAccess.Verify(token)
		if err != nil || tok == nil {
			return fail("invalid JWT subject/actor token")
		}
		sub := tok.Claims.Subject
		if sub == "" {
			return fail("JWT subject/actor token missing sub")
		}
		scope := oauth2.Scope(nil)
		if v, ok := tok.Claims.Private["scope"].(string); ok {
			scope = oauth2.ParseScope(v)
		}
		aud := make([]string, 0, len(tok.Claims.Audience))
		for _, a := range tok.Claims.Audience {
			if a != "" {
				aud = append(aud, a)
			}
		}
		return exchangeTokenInfo{Subject: sub, Scope: scope, Resources: aud}, nil
	default:
		return fail("unsupported subject/actor token type")
	}
}

func supportedRequestedTokenType(t string) bool {
	for _, s := range oauth2.SupportedTokenExchangeRequestedTypes() {
		if s == t {
			return true
		}
	}
	return false
}

func resolveTokenExchangeTargets(client *oauth2.Client, granted, resources, audiences []string) ([]string, error) {
	parsedResources, err := oauth2.ParseResourceIndicators(resources)
	if err != nil {
		return nil, err
	}
	if !client.AllowsResources(parsedResources) {
		return nil, oauth2.NewError(oauth2.ErrInvalidTarget, "resource not allowed for client")
	}
	narrowed, err := oauth2.NarrowResources(granted, parsedResources)
	if err != nil {
		return nil, err
	}
	out := append([]string(nil), narrowed...)
	for _, a := range audiences {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		out = appendUnique(out, a)
	}
	if len(resources) > 0 || len(audiences) > 0 {
		if len(out) == 0 {
			return nil, oauth2.NewError(oauth2.ErrInvalidTarget, "unable to issue token for requested target")
		}
	}
	return out, nil
}

func appendUnique(dst []string, v string) []string {
	for _, x := range dst {
		if x == v {
			return dst
		}
	}
	return append(dst, v)
}
