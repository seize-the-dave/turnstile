package service

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// CIBAService handles OpenID Client-Initiated Backchannel Authentication (poll mode).
type CIBAService struct {
	Clients    oauth2.ClientStore
	CIBA       oauth2.CIBAStore
	Generator  oauth2.TokenGenerator
	Auth       oauth2.ResourceOwnerAuthenticator
	Assertions *oauth2.AssertionRegistry
	Clock      oauth2.Clock
	Config     oauth2.ServerConfig
	Issuer     string
	Instrument *telemetry.Instrumentation
}

// CIBARequest is a backchannel authentication request (OpenID CIBA Core §7.1).
type CIBARequest struct {
	ClientID            string
	ClientSecret        string
	ClientAssertion     string
	ClientAssertionType string
	ClientCertificate   *x509.Certificate
	Request             string
	Scope               oauth2.Scope
	LoginHint           string
	IDTokenHint         string
	LoginHintToken      string
	BindingMessage      string
	UserCode            string
	RequestedExpiry     int
	Resources           []string
	Nonce               string
}

// RequestBackchannelAuth starts a CIBA authentication (poll delivery).
func (s *CIBAService) RequestBackchannelAuth(ctx context.Context, req CIBARequest, basicID, basicSecret string) (*oauth2.CIBAAuthenticationResponse, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "CIBAService.RequestBackchannelAuth")
	defer span.End()

	authReq := oauth2.TokenRequest{
		ClientID:            req.ClientID,
		ClientSecret:        req.ClientSecret,
		ClientAssertion:     req.ClientAssertion,
		ClientAssertionType: req.ClientAssertionType,
		ClientCertificate:   req.ClientCertificate,
	}
	client, err := authenticateClientWithAssertions(ctx, s.Clients, s.Assertions, s.Issuer, authReq, basicID, basicSecret)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsGrant(oauth2.GrantCIBA) {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "client not authorized for CIBA grant")
		recordSpanError(span, err)
		return nil, err
	}
	fapiMode := s.Config.FAPICIBA || client.FAPICIBA
	if fapiMode {
		if err := oauth2.ValidateFAPICIBAClient(client); err != nil {
			recordSpanError(span, err)
			return nil, err
		}
		if strings.TrimSpace(req.Request) == "" {
			err := oauth2.NewError(oauth2.ErrInvalidRequest, "FAPI CIBA requires a signed request object")
			recordSpanError(span, err)
			return nil, err
		}
	}
	if !client.AllowsCIBADelivery(oauth2.CIBADeliveryPoll) {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "only poll backchannel_token_delivery_mode is supported")
		recordSpanError(span, err)
		return nil, err
	}
	if strings.TrimSpace(req.Request) != "" {
		claims, errObj := oauth2.ExpandCIBARequestObject(req.Request, client, s.Issuer, s.Clock.Now(), fapiMode)
		if errObj != nil {
			recordSpanError(span, errObj)
			return nil, errObj
		}
		req.Scope = claims.Scope
		req.LoginHint = claims.LoginHint
		req.IDTokenHint = claims.IDTokenHint
		req.LoginHintToken = claims.LoginHintToken
		req.BindingMessage = claims.BindingMessage
		req.UserCode = claims.UserCode
		req.RequestedExpiry = claims.RequestedExpiry
		req.Resources = claims.Resources
		req.Nonce = claims.Nonce
	}
	if strings.TrimSpace(req.LoginHint) == "" && strings.TrimSpace(req.IDTokenHint) == "" && strings.TrimSpace(req.LoginHintToken) == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "login_hint, id_token_hint, or login_hint_token is required")
		recordSpanError(span, err)
		return nil, err
	}
	if strings.TrimSpace(req.IDTokenHint) != "" || strings.TrimSpace(req.LoginHintToken) != "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "id_token_hint and login_hint_token are not supported; use login_hint")
		recordSpanError(span, err)
		return nil, err
	}
	if req.UserCode != "" && !client.BackchannelUserCode {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "user_code is not enabled for this client")
		recordSpanError(span, err)
		return nil, err
	}

	scope := req.Scope
	if len(scope) > 0 && !client.AllowsScope(scope) {
		err := oauth2.NewError(oauth2.ErrInvalidScope, "invalid scope")
		recordSpanError(span, err)
		return nil, err
	}
	if len(scope) == 0 {
		scope = client.Scopes
	}
	parsedResources, err := oauth2.ParseResourceIndicators(req.Resources)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsResources(parsedResources) {
		err := oauth2.NewError(oauth2.ErrInvalidTarget, "resource not allowed for client")
		recordSpanError(span, err)
		return nil, err
	}

	authReqID, err := s.Generator.DeviceCode()
	if err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrServerError, "failed to issue auth_req_id")
	}

	ttl := s.Config.CIBAAuthReqTTL
	if ttl <= 0 {
		ttl = oauth2.DefaultConfig().CIBAAuthReqTTL
	}
	if req.RequestedExpiry > 0 {
		requested := time.Duration(req.RequestedExpiry) * time.Second
		if requested > 0 && requested < ttl {
			ttl = requested
		}
	}
	interval := s.Config.CIBAPollInterval
	if interval <= 0 {
		interval = oauth2.DefaultConfig().CIBAPollInterval
	}

	now := s.Clock.Now()
	rec := &oauth2.CIBAAuthenticationRequest{
		ClientID:       client.ID,
		Scope:          scope,
		Resources:      parsedResources,
		LoginHint:      strings.TrimSpace(req.LoginHint),
		BindingMessage: strings.TrimSpace(req.BindingMessage),
		UserCode:       strings.TrimSpace(req.UserCode),
		ExpiresAt:      now.Add(ttl),
		PollInterval:   interval,
		Nonce:          strings.TrimSpace(req.Nonce),
	}
	if err := s.CIBA.SaveAuthReq(ctx, authReqID, rec); err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrServerError, "failed to persist authentication request")
	}

	span.SetAttributes(attribute.String("client_id", client.ID))
	span.SetStatus(codes.Ok, "")
	return &oauth2.CIBAAuthenticationResponse{
		AuthReqID: authReqID,
		ExpiresIn: int64(ttl.Seconds()),
		Interval:  int64(interval.Seconds()),
	}, nil
}

// VerifyAuthReq completes end-user authentication/consent for a pending CIBA request (demo AS UI).
func (s *CIBAService) VerifyAuthReq(ctx context.Context, authReqID string) error {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "CIBAService.VerifyAuthReq")
	defer span.End()

	rec, err := s.CIBA.GetByAuthReqID(ctx, authReqID)
	if err != nil {
		recordSpanError(span, err)
		return err
	}
	if s.Clock.Now().After(rec.ExpiresAt) || rec.Consumed {
		err := oauth2.NewError(oauth2.ErrExpiredToken, "auth_req_id expired")
		recordSpanError(span, err)
		return err
	}
	authResult, err := s.Auth.Authenticate(ctx, oauth2.AuthenticationRequest{
		ClientID: rec.ClientID,
		Scope:    rec.Scope,
	})
	if err != nil {
		recordSpanError(span, err)
		return fmt.Errorf("authenticate: %w", err)
	}
	if authResult.Denied {
		_ = s.CIBA.DenyAuthReq(ctx, authReqID)
		return oauth2.NewError(oauth2.ErrAccessDenied, "resource owner denied access")
	}
	if client, cerr := s.Clients.GetClient(ctx, rec.ClientID); cerr == nil && !oauth2.AMRSatisfies(authResult.AMR, client.RequiredAMR) {
		_ = s.CIBA.DenyAuthReq(ctx, authReqID)
		err := oauth2.NewError(oauth2.ErrAccessDenied, "authentication methods do not satisfy required_amr")
		recordSpanError(span, err)
		return err
	}
	authTime := authResult.AuthTime
	if authTime.IsZero() {
		authTime = s.Clock.Now()
	}
	if err := s.CIBA.ApproveAuthReq(ctx, authReqID, authResult.Subject, authResult.AMR, authResult.ACR, authTime); err != nil {
		recordSpanError(span, err)
		return err
	}
	span.SetStatus(codes.Ok, "")
	return nil
}

func (s *CIBAService) tracer() telemetry.Tracer {
	if s.Instrument != nil {
		return s.Instrument.Tracer
	}
	return telemetry.NopTracer{}
}
