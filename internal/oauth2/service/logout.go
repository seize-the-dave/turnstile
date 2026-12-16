package service

import (
	"context"
	"net/url"
	"strings"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// LogoutService implements OpenID Connect RP-Initiated Logout 1.0
// (https://openid.net/specs/openid-connect-rpinitiated-1_0.html),
// OpenID Connect Front-Channel Logout 1.0
// (https://openid.net/specs/openid-connect-frontchannel-1_0.html), and
// OpenID Connect Back-Channel Logout 1.0
// (https://openid.net/specs/openid-connect-backchannel-1_0.html).
//
// Invariants:
//   - Clients, Tokens, and Keys must be non-nil when validating id_token_hint
//     or post_logout_redirect_uri.
//   - Struct fields are read-only after initialization.
//
// Concurrency: LogoutService is safe for concurrent use by multiple goroutines,
// provided the injected stores and KeySet are concurrency-safe.
type LogoutService struct {
	// Clients resolves registered post_logout_redirect_uris, frontchannel_logout_uri,
	// and backchannel_logout_uri.
	Clients oauth2.ClientStore
	// Tokens revokes outstanding access and refresh tokens for the logged-out subject.
	Tokens oauth2.TokenStore
	// Sessions tracks OP sessions (sid) and bound clients for Front-Channel and
	// Back-Channel Logout.
	Sessions oauth2.SessionStore
	// Keys verifies id_token_hint JWTs and signs Back-Channel Logout Tokens.
	Keys *jwa.KeySet
	// Issuer is the canonical OP issuer identifier validated against id_token_hint,
	// included in Front-Channel Logout iframe URLs, and set as "iss" in Logout Tokens.
	Issuer string
	// BackChannelSender delivers signed Logout Tokens to RP backchannel_logout_uri
	// endpoints. Defaults to &oauth2.HTTPBackChannelLogoutSender{} when nil.
	BackChannelSender oauth2.BackChannelLogoutSender
	// Clock supplies the current time for Logout Token iat/exp claims.
	// Defaults to time.Now when nil.
	Clock oauth2.Clock
	// LogoutTokenTTL is the lifetime of issued Logout Tokens.
	// Defaults to oauth2.DefaultLogoutTokenTTL when <= 0.
	LogoutTokenTTL time.Duration
	// Instrument optionally attaches OpenTelemetry tracing.
	Instrument *telemetry.Instrumentation
}

// Logout ends the OP session for the identified End-User, revokes outstanding
// tokens for the subject, collects OpenID Connect Front-Channel Logout iframe
// URLs for bound RPs, and validates any post_logout_redirect_uri (OpenID
// Connect RP-Initiated Logout 1.0 sections 2 and 3,
// https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout).
func (s *LogoutService) Logout(ctx context.Context, req oauth2.LogoutRequest) (*oauth2.LogoutResult, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "LogoutService.Logout")
	defer span.End()

	clientID := strings.TrimSpace(req.ClientID)
	postLogout := strings.TrimSpace(req.PostLogoutRedirectURI)
	hint := strings.TrimSpace(req.IDTokenHint)
	state := req.State

	var subject string
	var sessionID string
	// OpenID Connect RP-Initiated Logout 1.0 section 2
	// (https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout):
	//
	//	"If the id_token_hint parameter is present, the OP MUST validate that
	//	it was the issuer of the ID Token."
	//
	//	"When both client_id and id_token_hint are present, the OP MUST verify
	//	that the Client Identifier matches the one used when issuing the ID
	//	Token."
	if hint != "" {
		tok, err := oauth2.VerifyIDTokenHint(hint, s.Keys, s.Issuer, clientID)
		if err != nil {
			errObj := oauth2.NewError(oauth2.ErrInvalidRequest, "invalid id_token_hint")
			recordSpanError(span, errObj)
			return nil, errObj
		}
		subject = tok.Claims.Subject
		sessionID = oauth2.SessionIDFromClaims(tok.Claims)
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
		if sessionID != "" {
			span.SetAttributes(attribute.String("sid", sessionID))
		}
	}

	// OpenID Connect RP-Initiated Logout 1.0 section 3
	// (https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RedirectionAfterLogout):
	// prevent open-redirect attacks by requiring post_logout_redirect_uri to
	// match a pre-registered value for the identified client (paraphrase).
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

	clientIDs, err := s.sessionClients(ctx, sessionID, clientID)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	frontChannelURLs, err := s.frontChannelLogoutURLs(ctx, clientIDs, sessionID)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	// Revoke all outstanding tokens for the logged-out subject and terminate the
	// OP session so stolen or cached tokens cannot be reused after logout.
	if subject != "" {
		if err := s.Tokens.RevokeByResourceOwner(ctx, subject, ""); err != nil {
			errObj := oauth2.NewError(oauth2.ErrServerError, "logout failed")
			recordSpanError(span, errObj)
			return nil, errObj
		}
	}
	if s.Sessions != nil && sessionID != "" {
		if err := s.Sessions.EndSession(ctx, sessionID); err != nil {
			errObj := oauth2.NewError(oauth2.ErrServerError, "failed to end session")
			recordSpanError(span, errObj)
			return nil, errObj
		}
	}

	backChannelResults := s.notifyBackChannelLogout(ctx, clientIDs, subject, sessionID)

	result := &oauth2.LogoutResult{
		Subject:                  subject,
		ClientID:                 clientID,
		SessionID:                sessionID,
		FrontChannelLogoutURLs:   frontChannelURLs,
		BackChannelLogoutResults: backChannelResults,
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

func (s *LogoutService) sessionClients(ctx context.Context, sessionID, initiatingClientID string) ([]string, error) {
	if s.Clients == nil || s.Issuer == "" {
		return nil, nil
	}
	clientIDs := make([]string, 0)
	seen := make(map[string]struct{})
	if s.Sessions != nil && sessionID != "" {
		ids, err := s.Sessions.Clients(ctx, sessionID)
		if err != nil {
			return nil, oauth2.NewError(oauth2.ErrServerError, "failed to list session clients")
		}
		for _, id := range ids {
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			clientIDs = append(clientIDs, id)
		}
	}
	if initiatingClientID != "" {
		if _, ok := seen[initiatingClientID]; !ok {
			clientIDs = append(clientIDs, initiatingClientID)
		}
	}
	return clientIDs, nil
}

func (s *LogoutService) frontChannelLogoutURLs(ctx context.Context, clientIDs []string, sessionID string) ([]string, error) {
	if len(clientIDs) == 0 {
		return nil, nil
	}

	urls := make([]string, 0, len(clientIDs))
	for _, id := range clientIDs {
		client, err := s.Clients.GetClient(ctx, id)
		if err != nil || client == nil || strings.TrimSpace(client.FrontChannelLogoutURI) == "" {
			continue
		}
		// OpenID Connect Front-Channel Logout 1.0 section 2
		// (https://openid.net/specs/openid-connect-frontchannel-1_0.html#RPLogout):
		//
		//	"The OP MAY add these query parameters when rendering the logout URI,
		//	and if either is included, both MUST be:" (iss and sid).
		if sessionID == "" {
			// Without sid we cannot satisfy session-required clients, and cannot send iss alone.
			continue
		}
		u, err := oauth2.BuildFrontChannelLogoutURL(client.FrontChannelLogoutURI, s.Issuer, sessionID)
		if err != nil {
			return nil, oauth2.NewError(oauth2.ErrServerError, "invalid frontchannel_logout_uri")
		}
		urls = append(urls, u)
	}
	return urls, nil
}

func (s *LogoutService) notifyBackChannelLogout(ctx context.Context, clientIDs []string, subject, sessionID string) []oauth2.BackChannelLogoutDelivery {
	if len(clientIDs) == 0 || s.Clients == nil || s.Keys == nil || s.Issuer == "" {
		return nil
	}
	sender := s.BackChannelSender
	if sender == nil {
		sender = &oauth2.HTTPBackChannelLogoutSender{}
	}
	now := time.Now().UTC()
	if s.Clock != nil {
		now = s.Clock.Now().UTC()
	}
	ttl := s.LogoutTokenTTL
	if ttl <= 0 {
		ttl = oauth2.DefaultLogoutTokenTTL
	}

	var results []oauth2.BackChannelLogoutDelivery
	for _, id := range clientIDs {
		client, err := s.Clients.GetClient(ctx, id)
		if err != nil || client == nil || strings.TrimSpace(client.BackChannelLogoutURI) == "" {
			continue
		}
		delivery := oauth2.BackChannelLogoutDelivery{
			ClientID: client.ID,
			URI:      client.BackChannelLogoutURI,
		}
		if client.BackChannelLogoutSessionRequired && sessionID == "" {
			delivery.Error = "backchannel_logout_session_required but sid is unavailable"
			results = append(results, delivery)
			continue
		}
		if subject == "" && sessionID == "" {
			delivery.Error = "logout token requires at least one of sub or sid"
			results = append(results, delivery)
			continue
		}
		jti, err := oauth2.SecureRandomString(128)
		if err != nil {
			delivery.Error = "failed to generate jti"
			results = append(results, delivery)
			continue
		}
		claims, err := oauth2.BuildLogoutTokenClaims(s.Issuer, client.ID, subject, sessionID, jti, now, now.Add(ttl))
		if err != nil {
			delivery.Error = err.Error()
			results = append(results, delivery)
			continue
		}
		compact, err := oauth2.SignLogoutToken(s.Keys, claims)
		if err != nil {
			delivery.Error = err.Error()
			results = append(results, delivery)
			continue
		}
		if err := sender.SendLogoutToken(ctx, client.BackChannelLogoutURI, compact); err != nil {
			delivery.Error = err.Error()
			results = append(results, delivery)
			continue
		}
		delivery.Delivered = true
		results = append(results, delivery)
	}
	return results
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
