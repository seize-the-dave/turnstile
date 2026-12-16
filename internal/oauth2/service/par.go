package service

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"

	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// PARService handles the OAuth 2.0 Pushed Authorization Request endpoint
// (RFC 9126 section 2, https://www.rfc-editor.org/rfc/rfc9126#section-2),
// including JAR request objects (RFC 9101,
// https://www.rfc-editor.org/rfc/rfc9101).
//
// Invariants:
//   - Clients, PAR, and Clock must be non-nil before calling Push.
//   - Issued request_uri values carry 256 bits of cryptographic entropy and are
//     bound to the authenticated client for single-use consumption at /authorize.
//
// Concurrency: PARService is safe for concurrent use by multiple goroutines,
// provided the injected ClientStore and PARStore are concurrency-safe.
type PARService struct {
	// Clients resolves and authenticates clients calling the PAR endpoint.
	Clients oauth2.ClientStore
	// PAR persists pushed authorization requests until consumed or expired.
	PAR oauth2.PARStore
	// Clock supplies the current time for JAR validation and PAR expiration.
	Clock oauth2.Clock
	// Config supplies PARTTL (defaults to oauth2.DefaultConfig().PARTTL when <= 0).
	Config oauth2.ServerConfig
	// Instrument optionally attaches OpenTelemetry tracing.
	Instrument *telemetry.Instrumentation
	// Issuer is the authorization server's canonical issuer identifier used as
	// the expected aud for RFC 9101 JAR request objects.
	Issuer string
}

// PARRequest carries the authorization parameters and client authentication
// credentials submitted to the PAR endpoint (RFC 9126 section 2.1,
// https://www.rfc-editor.org/rfc/rfc9126#section-2.1).
type PARRequest struct {
	oauth2.AuthorizeRequest
	// ClientSecret is the optional form-body client secret (RFC 6749 section 2.3.1).
	ClientSecret string
	// ClientCertificate is the optional TLS client certificate for RFC 8705 mTLS
	// client authentication.
	ClientCertificate *x509.Certificate
}

// Push authenticates the client, optionally expands a JAR request object
// (RFC 9101), validates authorization parameters, and stores a short-lived
// single-use request_uri (RFC 9126 section 2.1 / 2.2,
// https://www.rfc-editor.org/rfc/rfc9126#section-2.1).
func (s *PARService) Push(ctx context.Context, req PARRequest, basicID, basicSecret string) (*oauth2.PARResponse, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "PARService.Push")
	defer span.End()

	// RFC 9126 section 2.1 (https://www.rfc-editor.org/rfc/rfc9126#section-2.1):
	// the PAR endpoint must reject requests that include a request_uri parameter
	// (paraphrase).
	if req.RequestURI != "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "request_uri must not be provided to PAR")
		recordSpanError(span, err)
		return nil, err
	}

	client, err := authenticateClientStatic(ctx, s.Clients, oauth2.TokenRequest{
		ClientID:          req.ClientID,
		ClientSecret:      req.ClientSecret,
		ClientCertificate: req.ClientCertificate,
	}, basicID, basicSecret)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	authz := req.AuthorizeRequest
	if authz.Request != "" {
		fromJWT, errJAR := oauth2.ExpandRequestObject(authz.Request, client, s.Issuer, s.Clock.Now())
		if errJAR != nil {
			recordSpanError(span, errJAR)
			return nil, errJAR
		}
		authz, err = oauth2.MergeJARRequest(authz, fromJWT)
		if err != nil {
			recordSpanError(span, err)
			return nil, err
		}
	}

	if err := validateAuthorizeParams(client, authz); err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	ttl := s.Config.PARTTL
	if ttl <= 0 {
		ttl = oauth2.DefaultConfig().PARTTL
	}
	now := s.Clock.Now()
	uri, err := newRequestURI()
	if err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrServerError, "failed to issue request_uri")
	}
	resources, _ := oauth2.ParseResourceIndicators(authz.Resources)
	rec := &oauth2.PushedAuthorizationRequest{
		ClientID:             client.ID,
		ResponseType:         authz.ResponseType,
		RedirectURI:          authz.RedirectURI,
		Scope:                authz.Scope,
		State:                authz.State,
		CodeChallenge:        authz.CodeChallenge,
		CodeChallengeMethod:  authz.CodeChallengeMethod,
		Resources:            resources,
		AuthorizationDetails: oauth2.CloneAuthorizationDetails(authz.AuthorizationDetails),
		Nonce:                authz.Nonce,
		ACRValues:            append([]string(nil), authz.ACRValues...),
		MaxAge:               authz.MaxAge,
		MaxAgeSet:            authz.MaxAgeSet,
		ExpiresAt:            now.Add(ttl),
	}
	if err := s.PAR.SavePAR(ctx, uri, rec); err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrServerError, "failed to store pushed request")
	}
	span.SetAttributes(attribute.String("client_id", client.ID))
	span.SetStatus(codes.Ok, "")
	return &oauth2.PARResponse{
		RequestURI: uri,
		ExpiresIn:  int64(ttl.Seconds()),
	}, nil
}

// newRequestURI generates an unguessable RFC 9126 section 2.2 request_uri with
// 256 bits of entropy from crypto/rand
// (https://www.rfc-editor.org/rfc/rfc9126#section-2.2).
func newRequestURI() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return oauth2.RequestURIPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// validateAuthorizeParams validates pushed authorization parameters against the
// client's registered redirect URIs, grants, scopes, RFC 8707 resources,
// RFC 9396 authorization_details, and RFC 7636 PKCE policy before persisting
// the PAR record (RFC 9126 section 2.1,
// https://www.rfc-editor.org/rfc/rfc9126#section-2.1).
func validateAuthorizeParams(client *oauth2.Client, req oauth2.AuthorizeRequest) error {
	if req.ResponseType != oauth2.ResponseTypeCode {
		return oauth2.NewError(oauth2.ErrUnsupportedResponseType, "only response_type=code is supported")
	}
	if req.RedirectURI == "" {
		return oauth2.NewError(oauth2.ErrInvalidRequest, "redirect_uri is required")
	}
	if !client.AllowsRedirectURI(req.RedirectURI) {
		return oauth2.NewError(oauth2.ErrInvalidRequest, "invalid redirect_uri")
	}
	if !client.AllowsGrant(oauth2.GrantAuthorizationCode) {
		return oauth2.NewError(oauth2.ErrUnauthorizedClient, "client not authorized for authorization code grant")
	}
	if len(req.Scope) > 0 && !client.AllowsScope(req.Scope) {
		return oauth2.NewError(oauth2.ErrInvalidScope, "requested scope exceeds client allowance")
	}
	resources, err := oauth2.ParseResourceIndicators(req.Resources)
	if err != nil {
		return err
	}
	if !client.AllowsResources(resources) {
		return oauth2.NewError(oauth2.ErrInvalidTarget, "resource not allowed for client")
	}
	if !client.AllowsAuthorizationDetails(req.AuthorizationDetails) {
		return oauth2.NewError(oauth2.ErrInvalidAuthorizationDetails, "authorization_details type not allowed for client")
	}
	pkce, err := oauth2.ParsePKCERequest(req.CodeChallenge, req.CodeChallengeMethod)
	if err != nil {
		return err
	}
	if oauth2.PKCERequired(client) && pkce == nil {
		return oauth2.NewError(oauth2.ErrInvalidRequest, "code_challenge is required for public clients")
	}
	if pkce != nil && oauth2.RequirePKCES256(client) && pkce.Method != oauth2.CodeChallengeS256 {
		return oauth2.NewError(oauth2.ErrInvalidRequest, "code_challenge_method S256 is required for this client")
	}
	return nil
}

func (s *PARService) tracer() telemetry.Tracer {
	if s.Instrument != nil {
		return s.Instrument.Tracer
	}
	return telemetry.NopTracer{}
}
