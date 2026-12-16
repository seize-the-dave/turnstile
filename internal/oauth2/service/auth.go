package service

import (
	"context"
	"fmt"

	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// AuthorizeService handles the authorization endpoint (RFC 6749 section 4.1).
type AuthorizeService struct {
	Clients    oauth2.ClientStore
	Codes      oauth2.CodeStore
	PAR        oauth2.PARStore
	Sessions   oauth2.SessionStore
	Tokens     oauth2.TokenGenerator
	Auth       oauth2.ResourceOwnerAuthenticator
	Clock      oauth2.Clock
	Config     oauth2.ServerConfig
	Instrument *telemetry.Instrumentation
	// Issuer is used as JAR request-object audience (RFC 9101).
	Issuer string
}

// Authorize validates the request, authenticates the resource owner, and issues an authorization code.
func (s *AuthorizeService) Authorize(ctx context.Context, req oauth2.AuthorizeRequest) (*oauth2.AuthorizeResult, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "AuthorizeService.Authorize")
	defer span.End()
	span.SetAttributes(attribute.String("client_id", req.ClientID))

	if req.Request != "" && req.RequestURI != "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "request and request_uri must not both be present")
		recordSpanError(span, err)
		return nil, err
	}
	if req.Request != "" {
		expanded, err := s.expandRequestObject(ctx, req)
		if err != nil {
			recordSpanError(span, err)
			return nil, err
		}
		req = expanded
		span.SetAttributes(attribute.String("client_id", req.ClientID), attribute.Bool("jar", true))
	}
	if req.RequestURI != "" {
		expanded, err := s.expandRequestURI(ctx, req)
		if err != nil {
			recordSpanError(span, err)
			return nil, err
		}
		req = expanded
		span.SetAttributes(attribute.String("client_id", req.ClientID), attribute.Bool("par", true))
	}

	if req.ResponseType != oauth2.ResponseTypeCode {
		err := oauth2.NewError(oauth2.ErrUnsupportedResponseType, "only response_type=code is supported")
		recordSpanError(span, err)
		return nil, err
	}
	if req.ClientID == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "client_id is required")
		recordSpanError(span, err)
		return nil, err
	}
	if req.RedirectURI == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "redirect_uri is required")
		recordSpanError(span, err)
		return nil, err
	}

	client, err := s.Clients.GetClient(ctx, req.ClientID)
	if err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "unknown client")
	}
	if !client.AllowsRedirectURI(req.RedirectURI) {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "invalid redirect_uri")
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsGrant(oauth2.GrantAuthorizationCode) {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "client not authorized for authorization code grant")
		recordSpanError(span, err)
		return nil, err
	}
	if len(req.Scope) > 0 && !client.AllowsScope(req.Scope) {
		err := oauth2.NewError(oauth2.ErrInvalidScope, "requested scope exceeds client allowance")
		recordSpanError(span, err)
		return nil, err
	}
	resources, err := oauth2.ParseResourceIndicators(req.Resources)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsResources(resources) {
		err := oauth2.NewError(oauth2.ErrInvalidTarget, "resource not allowed for client")
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsAuthorizationDetails(req.AuthorizationDetails) {
		err := oauth2.NewError(oauth2.ErrInvalidAuthorizationDetails, "authorization_details type not allowed for client")
		recordSpanError(span, err)
		return nil, err
	}

	pkce, err := oauth2.ParsePKCERequest(req.CodeChallenge, req.CodeChallengeMethod)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if oauth2.PKCERequired(client) && pkce == nil {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "code_challenge is required for public clients")
		recordSpanError(span, err)
		return nil, err
	}
	if pkce != nil && oauth2.RequirePKCES256(client) && pkce.Method != oauth2.CodeChallengeS256 {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "code_challenge_method S256 is required for this client")
		recordSpanError(span, err)
		return nil, err
	}

	scope := req.Scope
	if len(scope) == 0 {
		scope = client.Scopes
	}

	var maxAgePtr *int
	if req.MaxAgeSet {
		v := req.MaxAge
		maxAgePtr = &v
	}
	authResult, err := s.Auth.Authenticate(ctx, oauth2.AuthenticationRequest{
		ClientID:  req.ClientID,
		Scope:     scope,
		State:     req.State,
		ACRValues: append([]string(nil), req.ACRValues...),
		MaxAge:    maxAgePtr,
	})
	if err != nil {
		recordSpanError(span, err)
		return nil, fmt.Errorf("authenticate: %w", err)
	}
	if authResult.Denied {
		err := oauth2.NewError(oauth2.ErrAccessDenied, "resource owner denied access")
		recordSpanError(span, err)
		return nil, err
	}
	amr := oauth2.NormalizeAMR(authResult.AMR)
	if !oauth2.AMRSatisfies(amr, client.RequiredAMR) {
		err := oauth2.NewError(oauth2.ErrAccessDenied, "authentication methods do not satisfy required_amr")
		recordSpanError(span, err)
		return nil, err
	}
	now := s.Clock.Now()
	authTime := authResult.AuthTime
	if authTime.IsZero() {
		authTime = now
	}
	if !oauth2.AuthAgeOK(authTime, now, req.MaxAge, req.MaxAgeSet) {
		err := oauth2.NewError(oauth2.ErrUnmetAuthenticationRequirements, "authentication is too old for max_age")
		recordSpanError(span, err)
		return nil, err
	}
	if !oauth2.ACRSatisfies(authResult.ACR, req.ACRValues) {
		err := oauth2.NewError(oauth2.ErrUnmetAuthenticationRequirements, "authentication does not satisfy acr_values")
		recordSpanError(span, err)
		return nil, err
	}
	acr := oauth2.SelectACR(authResult.ACR, req.ACRValues)

	code, err := s.Tokens.AuthorizationCode()
	if err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrServerError, "failed to issue code")
	}

	var sessionID string
	if s.Sessions != nil && scope.Contains(oauth2.ScopeOpenID) {
		sid, errSess := s.Sessions.EnsureSession(ctx, authResult.Subject)
		if errSess != nil {
			recordSpanError(span, errSess)
			return nil, oauth2.NewError(oauth2.ErrServerError, "failed to create session")
		}
		if err := s.Sessions.BindClient(ctx, sid, client.ID); err != nil {
			recordSpanError(span, err)
			return nil, oauth2.NewError(oauth2.ErrServerError, "failed to bind session client")
		}
		sessionID = sid
	}

	rec := &oauth2.AuthorizationCode{
		Code:                 code,
		ClientID:             client.ID,
		RedirectURI:          req.RedirectURI,
		Scope:                scope,
		ResourceOwner:        authResult.Subject,
		Resources:            resources,
		ExpiresAt:            now.Add(s.Config.AuthorizationCodeTTL),
		PKCE:                 pkce,
		AuthorizationDetails: oauth2.CloneAuthorizationDetails(req.AuthorizationDetails),
		Nonce:                req.Nonce,
		AuthTime:             authTime,
		ACR:                  acr,
		MaxAgeSet:            req.MaxAgeSet,
		AMR:                  amr,
		SessionID:            sessionID,
	}
	if err := s.Codes.SaveCode(ctx, code, rec); err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrServerError, "failed to persist code")
	}

	span.SetStatus(codes.Ok, "")
	return &oauth2.AuthorizeResult{Code: code, State: req.State}, nil
}

func (s *AuthorizeService) expandRequestObject(ctx context.Context, req oauth2.AuthorizeRequest) (oauth2.AuthorizeRequest, error) {
	if req.ClientID == "" {
		return oauth2.AuthorizeRequest{}, oauth2.NewError(oauth2.ErrInvalidRequest, "client_id is required")
	}
	client, err := s.Clients.GetClient(ctx, req.ClientID)
	if err != nil {
		return oauth2.AuthorizeRequest{}, oauth2.NewError(oauth2.ErrInvalidClient, "unknown client")
	}
	fromJWT, err := oauth2.ExpandRequestObject(req.Request, client, s.Issuer, s.Clock.Now())
	if err != nil {
		return oauth2.AuthorizeRequest{}, err
	}
	return oauth2.MergeJARRequest(req, fromJWT)
}

func (s *AuthorizeService) expandRequestURI(ctx context.Context, req oauth2.AuthorizeRequest) (oauth2.AuthorizeRequest, error) {
	if s.PAR == nil {
		return oauth2.AuthorizeRequest{}, oauth2.NewError(oauth2.ErrInvalidRequest, "request_uri is not supported")
	}
	// RFC 9126: authorize redirect carries client_id + request_uri (not a full parameter set).
	if req.RedirectURI != "" || len(req.Scope) > 0 || req.CodeChallenge != "" || req.CodeChallengeMethod != "" || len(req.Resources) > 0 {
		return oauth2.AuthorizeRequest{}, oauth2.NewError(oauth2.ErrInvalidRequest, "authorization parameters must not be mixed with request_uri")
	}
	rec, err := s.PAR.ConsumePAR(ctx, req.RequestURI)
	if err != nil {
		return oauth2.AuthorizeRequest{}, err
	}
	if req.ClientID != "" && req.ClientID != rec.ClientID {
		return oauth2.AuthorizeRequest{}, oauth2.NewError(oauth2.ErrInvalidRequest, "request_uri client mismatch")
	}
	return oauth2.AuthorizeRequest{
		ResponseType:         rec.ResponseType,
		ClientID:             rec.ClientID,
		RedirectURI:          rec.RedirectURI,
		Scope:                rec.Scope,
		State:                rec.State,
		CodeChallenge:        rec.CodeChallenge,
		CodeChallengeMethod:  rec.CodeChallengeMethod,
		Resources:            append([]string(nil), rec.Resources...),
		AuthorizationDetails: oauth2.CloneAuthorizationDetails(rec.AuthorizationDetails),
		Nonce:                rec.Nonce,
		ACRValues:            append([]string(nil), rec.ACRValues...),
		MaxAge:               rec.MaxAge,
		MaxAgeSet:            rec.MaxAgeSet,
	}, nil
}

func (s *AuthorizeService) tracer() telemetry.Tracer {
	if s.Instrument != nil {
		return s.Instrument.Tracer
	}
	return telemetry.NopTracer{}
}
