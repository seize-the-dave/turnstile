// Package service implements the OAuth 2.0 and OpenID Connect authorization
// server use cases (see ARCHITECTURE.md).
//
// Specifications implemented:
//   - RFC 6749: The OAuth 2.0 Authorization Framework
//     (https://www.rfc-editor.org/rfc/rfc6749)
//   - RFC 7009: OAuth 2.0 Token Revocation
//     (https://www.rfc-editor.org/rfc/rfc7009)
//   - RFC 7521 / RFC 7522 / RFC 7523: Assertion Framework, SAML 2.0, and JWT
//     Bearer Profiles (https://www.rfc-editor.org/rfc/rfc7521,
//     https://www.rfc-editor.org/rfc/rfc7522, https://www.rfc-editor.org/rfc/rfc7523)
//   - RFC 7591 / RFC 7592: Dynamic Client Registration and Management
//     (https://www.rfc-editor.org/rfc/rfc7591, https://www.rfc-editor.org/rfc/rfc7592)
//   - RFC 7636: Proof Key for Code Exchange (PKCE)
//     (https://www.rfc-editor.org/rfc/rfc7636)
//   - RFC 7662: OAuth 2.0 Token Introspection
//     (https://www.rfc-editor.org/rfc/rfc7662)
//   - RFC 8176: Authentication Method Reference Values
//     (https://www.rfc-editor.org/rfc/rfc8176)
//   - RFC 8252: OAuth 2.0 for Native Apps
//     (https://www.rfc-editor.org/rfc/rfc8252)
//   - RFC 8628: OAuth 2.0 Device Authorization Grant
//     (https://www.rfc-editor.org/rfc/rfc8628)
//   - RFC 8693: OAuth 2.0 Token Exchange
//     (https://www.rfc-editor.org/rfc/rfc8693)
//   - RFC 8705: Mutual-TLS Client Authentication and Certificate-Bound Access Tokens
//     (https://www.rfc-editor.org/rfc/rfc8705)
//   - RFC 8707: Resource Indicators for OAuth 2.0
//     (https://www.rfc-editor.org/rfc/rfc8707)
//   - RFC 9068: JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens
//     (https://www.rfc-editor.org/rfc/rfc9068)
//   - RFC 9101: OAuth 2.0 JWT-Secured Authorization Request (JAR)
//     (https://www.rfc-editor.org/rfc/rfc9101)
//   - RFC 9126: OAuth 2.0 Pushed Authorization Requests (PAR)
//     (https://www.rfc-editor.org/rfc/rfc9126)
//   - RFC 9396: OAuth 2.0 Rich Authorization Requests (RAR)
//     (https://www.rfc-editor.org/rfc/rfc9396)
//   - RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP)
//     (https://www.rfc-editor.org/rfc/rfc9449)
//   - RFC 9470: OAuth 2.0 Step Up Authentication Challenge Protocol
//     (https://www.rfc-editor.org/rfc/rfc9470)
//   - RFC 9700: Best Current Practice for OAuth 2.0 Security
//     (https://www.rfc-editor.org/rfc/rfc9700)
//   - RFC 10070: Updating Audience Values for OAuth 2.0 Client Assertion
//     Authentication and Assertion-based Authorization Grants
//     (https://www.rfc-editor.org/rfc/rfc10070)
//   - OpenID Connect Core 1.0
//     (https://openid.net/specs/openid-connect-core-1_0.html)
//   - OpenID Connect RP-Initiated Logout 1.0
//     (https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
//   - OpenID Connect Front-Channel Logout 1.0
//     (https://openid.net/specs/openid-connect-frontchannel-1_0.html)
//   - OpenID Connect Client-Initiated Backchannel Authentication (CIBA) Flow Core 1.0
//     (https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html)
package service

import (
	"context"
	"fmt"

	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// AuthorizeService handles the OAuth 2.0 authorization endpoint (RFC 6749
// section 3.1, https://www.rfc-editor.org/rfc/rfc6749#section-3.1) for the
// authorization code grant (RFC 6749 section 4.1,
// https://www.rfc-editor.org/rfc/rfc6749#section-4.1), including PKCE
// (RFC 7636), JAR (RFC 9101), PAR (RFC 9126), Resource Indicators (RFC 8707),
// RAR (RFC 9396), AMR policy (RFC 8176), and Step-Up Authentication (RFC 9470).
//
// Invariants:
//   - Clients, Codes, Tokens, Auth, and Clock must be non-nil before calling
//     Authorize.
//   - Struct fields are read-only after initialization.
//
// Concurrency: AuthorizeService is safe for concurrent use by multiple
// goroutines, provided the injected stores and authenticator are
// concurrency-safe.
type AuthorizeService struct {
	// Clients resolves registered OAuth 2.0 clients and validates their
	// redirect URIs, grants, scopes, resources, and policies.
	Clients oauth2.ClientStore
	// Codes persists short-lived, single-use authorization codes
	// (RFC 6749 section 4.1.2, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2).
	Codes oauth2.CodeStore
	// PAR resolves and consumes single-use RFC 9126 request_uri values.
	// Optional; when nil, request_uri requests are rejected.
	PAR oauth2.PARStore
	// Sessions tracks OP sessions for OpenID Connect Front-Channel Logout
	// (https://openid.net/specs/openid-connect-frontchannel-1_0.html). Optional.
	Sessions oauth2.SessionStore
	// Tokens generates high-entropy authorization codes.
	Tokens oauth2.TokenGenerator
	// Auth authenticates the resource owner and obtains consent.
	Auth oauth2.ResourceOwnerAuthenticator
	// Clock supplies the current time for code expiration and max_age checks.
	Clock oauth2.Clock
	// Config supplies authorization code TTL and server policy settings.
	Config oauth2.ServerConfig
	// Instrument optionally attaches OpenTelemetry tracing.
	Instrument *telemetry.Instrumentation
	// Issuer is the authorization server's canonical issuer identifier used as
	// the expected aud when validating RFC 9101 JAR request objects
	// (https://www.rfc-editor.org/rfc/rfc9101#section-4).
	Issuer string
}

// Authorize validates an authorization request (expanding JAR request objects
// or PAR request_uri values when present), authenticates the resource owner,
// enforces PKCE, AMR, and RFC 9470 step-up requirements, and issues a
// short-lived single-use authorization code (RFC 6749 section 4.1.1 / 4.1.2,
// https://www.rfc-editor.org/rfc/rfc6749#section-4.1.1).
//
// Only response_type=code is accepted; the implicit grant is intentionally
// unsupported per RFC 9700 section 2.1.2
// (https://www.rfc-editor.org/rfc/rfc9700#section-2.1.2, see ARCHITECTURE.md).
func (s *AuthorizeService) Authorize(ctx context.Context, req oauth2.AuthorizeRequest) (*oauth2.AuthorizeResult, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "AuthorizeService.Authorize")
	defer span.End()
	span.SetAttributes(attribute.String("client_id", req.ClientID))

	// RFC 9101 section 5 (https://www.rfc-editor.org/rfc/rfc9101#section-5):
	// request and request_uri are mutually exclusive in an authorization request
	// (paraphrase).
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
	// RFC 6749 section 3.1.2.3 / RFC 9700 section 4.1
	// (https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2.3): validate the
	// redirect_uri against registered values (exact match, with the RFC 8252
	// section 7.3 loopback port exception) before issuing a code or redirecting
	// (paraphrase).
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

	// RFC 7636 section 4.3 (https://www.rfc-editor.org/rfc/rfc7636#section-4.3)
	// and RFC 8252 section 8.1 (https://www.rfc-editor.org/rfc/rfc8252#section-8.1):
	// public clients must present a PKCE code_challenge, and native/web clients
	// must use S256 per RFC 9700 section 2.1.1 (paraphrase).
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
	// RFC 8176 (https://www.rfc-editor.org/rfc/rfc8176): enforce optional
	// per-client required_amr authentication method policy.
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
	// RFC 9470 section 5 (https://www.rfc-editor.org/rfc/rfc9470#section-5):
	//
	//	"That is, the requested acr value is included in the access token if
	//	the authentication operation successfully met its requirements;
	//	otherwise, the authorization request fails and returns an
	//	unmet_authentication_requirements error as defined in [OIDCUAR]."
	//
	// Enforce both max_age freshness (OIDC Core section 3.1.2.1) and acr_values.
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

	var sessionState string
	if sessionID != "" {
		var errSS error
		sessionState, errSS = oauth2.NewSessionState(client.ID, req.RedirectURI, sessionID)
		if errSS != nil {
			recordSpanError(span, errSS)
			return nil, oauth2.NewError(oauth2.ErrServerError, "failed to compute session_state")
		}
	}

	span.SetStatus(codes.Ok, "")
	return &oauth2.AuthorizeResult{
		Code:         code,
		State:        req.State,
		SessionState: sessionState,
		SessionID:    sessionID,
	}, nil
}

// expandRequestObject verifies an RFC 9101 JAR signed request JWT against the
// client's registered JWKS and merges its claims with outer query parameters
// (https://www.rfc-editor.org/rfc/rfc9101#section-6).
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

// expandRequestURI consumes a single-use RFC 9126 PAR request_uri and verifies
// client ownership (https://www.rfc-editor.org/rfc/rfc9126#section-4).
//
// RFC 9126 section 4:
//
//	"Authorization servers SHOULD treat "request_uri" values as one-time
//	use but MAY allow for duplicate requests due to a user
//	reloading/refreshing their user agent. An expired "request_uri" MUST
//	be rejected as invalid."
func (s *AuthorizeService) expandRequestURI(ctx context.Context, req oauth2.AuthorizeRequest) (oauth2.AuthorizeRequest, error) {
	if s.PAR == nil {
		return oauth2.AuthorizeRequest{}, oauth2.NewError(oauth2.ErrInvalidRequest, "request_uri is not supported")
	}
	// RFC 9126 section 4 (https://www.rfc-editor.org/rfc/rfc9126#section-4):
	// authorize redirects using PAR carry client_id and request_uri rather than
	// mixing extra authorization parameters (paraphrase).
	if req.RedirectURI != "" || len(req.Scope) > 0 || req.CodeChallenge != "" || req.CodeChallengeMethod != "" || len(req.Resources) > 0 {
		return oauth2.AuthorizeRequest{}, oauth2.NewError(oauth2.ErrInvalidRequest, "authorization parameters must not be mixed with request_uri")
	}
	rec, err := s.PAR.ConsumePAR(ctx, req.RequestURI)
	if err != nil {
		return oauth2.AuthorizeRequest{}, err
	}
	// RFC 9126 section 4 (https://www.rfc-editor.org/rfc/rfc9126#section-4):
	// ensure the request_uri was issued to the client_id presenting it (paraphrase).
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
