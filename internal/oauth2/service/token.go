package service

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"net/url"
	"strings"
	"time"

	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// TokenService handles the OAuth 2.0 token endpoint (RFC 6749 section 3.2,
// https://www.rfc-editor.org/rfc/rfc6749#section-3.2) as well as token
// revocation (RFC 7009, https://www.rfc-editor.org/rfc/rfc7009), token
// introspection (RFC 7662, https://www.rfc-editor.org/rfc/rfc7662), and the
// OpenID Connect UserInfo endpoint (OpenID Connect Core 1.0 section 5.3,
// https://openid.net/specs/openid-connect-core-1_0.html#UserInfo).
//
// Supported grant types: authorization_code (RFC 6749 section 4.1 + RFC 7636
// PKCE), client_credentials (RFC 6749 section 4.4), refresh_token with
// rotation (RFC 6749 section 6 + RFC 9700 section 4.14), device_code
// (RFC 8628), CIBA poll (OpenID CIBA Core 1.0), JWT/SAML 2.0 bearer assertions
// (RFC 7521 / RFC 7522 / RFC 7523), and token exchange (RFC 8693).
//
// Invariants:
//   - Clients, Tokens, Generator, and Clock must be non-nil before calling
//     any method on TokenService.
//   - Struct fields are read-only after initialization.
//
// Concurrency: TokenService is safe for concurrent use by multiple goroutines,
// provided the injected stores, signers, and verifiers are concurrency-safe.
type TokenService struct {
	// Clients resolves and authenticates OAuth 2.0 clients.
	Clients oauth2.ClientStore
	// Codes consumes single-use authorization codes (RFC 6749 section 4.1.2).
	Codes oauth2.CodeStore
	// Devices tracks RFC 8628 device authorization records and poll intervals.
	Devices oauth2.DeviceStore
	// CIBA tracks OpenID Connect CIBA authentication requests and poll intervals.
	CIBA oauth2.CIBAStore
	// Tokens persists hashed access and refresh tokens and code-issue audit records.
	Tokens oauth2.TokenStore
	// Generator produces cryptographically random opaque tokens and jti values.
	Generator oauth2.TokenGenerator
	// Clock supplies the current time for token issuance and expiry checks.
	Clock oauth2.Clock
	// Config supplies token TTLs and protocol flags (e.g. FAPICIBA).
	Config oauth2.ServerConfig
	// Instrument optionally attaches OpenTelemetry tracing and token metrics.
	Instrument *telemetry.Instrumentation
	// Issuer is the authorization server canonical issuer identifier
	// (RFC 8414 section 2, RFC 9068 section 2.2 iss).
	Issuer string
	// AccessJWT signs RFC 9068 JWT access tokens (typ=at+jwt) when a client
	// uses access_token_format=jwt or requests urn:ietf:params:oauth:token-type:jwt.
	AccessJWT oauth2.AccessTokenJWTSigner
	// JWTAccess optionally verifies JWT access tokens during introspection
	// (RFC 7662), token exchange (RFC 8693), and UserInfo (OIDC Core section 5.3).
	// When nil, only opaque tokens from Tokens are accepted.
	JWTAccess oauth2.JWTVerifier
	// Assertions holds RFC 7521 assertion profiles for client authentication
	// and JWT/SAML 2.0 bearer authorization grants.
	Assertions *oauth2.AssertionRegistry
	// IDTokens signs OpenID Connect ID Tokens when the granted scope includes
	// openid (OpenID Connect Core 1.0 section 2).
	IDTokens oauth2.IDTokenSigner
	// Sessions binds OP session IDs (sid) for OpenID Connect Front-Channel
	// Logout (https://openid.net/specs/openid-connect-frontchannel-1_0.html). Optional.
	Sessions oauth2.SessionStore
}

// Token dispatches an OAuth 2.0 token endpoint request by grant_type and
// returns a token response or protocol error (RFC 6749 section 3.2,
// https://www.rfc-editor.org/rfc/rfc6749#section-3.2).
//
// The resource owner password credentials grant (RFC 6749 section 4.3) is
// intentionally omitted per RFC 9700 section 2.4
// (https://www.rfc-editor.org/rfc/rfc9700#section-2.4, see ARCHITECTURE.md)
// and returns unsupported_grant_type.
func (s *TokenService) Token(ctx context.Context, req oauth2.TokenRequest, basicClientID, basicClientSecret string) (*oauth2.TokenResponse, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "TokenService.Token")
	defer span.End()
	span.SetAttributes(attribute.String("grant_type", string(req.GrantType)))

	switch req.GrantType {
	case oauth2.GrantAuthorizationCode:
		return s.authorizationCode(ctx, span, req, basicClientID, basicClientSecret)
	case oauth2.GrantClientCredentials:
		return s.clientCredentials(ctx, span, req, basicClientID, basicClientSecret)
	case oauth2.GrantRefreshToken:
		return s.refreshToken(ctx, span, req, basicClientID, basicClientSecret)
	case oauth2.GrantDeviceCode:
		return s.deviceCode(ctx, span, req, basicClientID, basicClientSecret)
	case oauth2.GrantCIBA:
		return s.cibaGrant(ctx, span, req, basicClientID, basicClientSecret)
	case oauth2.GrantTypeJWTBearer, oauth2.GrantTypeSAML2Bearer:
		return s.assertionGrant(ctx, span, req, basicClientID, basicClientSecret)
	case oauth2.GrantTypeTokenExchange:
		return s.tokenExchange(ctx, span, req, basicClientID, basicClientSecret)
	default:
		err := oauth2.NewError(oauth2.ErrUnsupportedGrantType, "grant type not supported")
		recordSpanError(span, err)
		return nil, err
	}
}

func (s *TokenService) authorizationCode(ctx context.Context, span telemetry.Span, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.TokenResponse, error) {
	client, err := s.authenticateClient(ctx, req, basicID, basicSecret)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsGrant(oauth2.GrantAuthorizationCode) {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "grant not allowed")
		recordSpanError(span, err)
		return nil, err
	}
	if req.Code == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "code is required")
		recordSpanError(span, err)
		return nil, err
	}
	if req.RedirectURI == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "redirect_uri is required")
		recordSpanError(span, err)
		return nil, err
	}

	// RFC 6749 section 4.1.2 (https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2):
	//
	//	"The client MUST NOT use the authorization code more than once. If an
	//	authorization code is used more than once, the authorization server
	//	MUST deny the request and SHOULD revoke (when possible) all tokens
	//	previously issued based on that authorization code."
	if prior, ok, _ := s.Tokens.GetCodeIssue(ctx, req.Code); ok && prior != nil {
		_ = s.Tokens.RevokeByAccessTokenHash(ctx, prior.AccessTokenHash)
		_ = s.Tokens.RevokeByRefreshTokenHash(ctx, prior.RefreshTokenHash)
		err := oauth2.NewError(oauth2.ErrInvalidGrant, "authorization code was already redeemed")
		recordSpanError(span, err)
		return nil, err
	}

	codeRec, err := s.Codes.ConsumeCode(ctx, req.Code)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	// RFC 6749 section 4.1.2 / 4.1.3 (https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3):
	//
	//	"The authorization code is bound to the client identifier and
	//	redirection URI."
	if codeRec.ClientID != client.ID || codeRec.RedirectURI != req.RedirectURI {
		err := oauth2.NewError(oauth2.ErrInvalidGrant, "code mismatch")
		recordSpanError(span, err)
		return nil, err
	}
	// RFC 7636 section 4.6 (https://www.rfc-editor.org/rfc/rfc7636#section-4.6):
	//
	//	"Upon receipt of the request at the token endpoint, the server verifies
	//	it by calculating the code challenge from the received "code_verifier"
	//	and comparing it with the previously associated "code_challenge", after
	//	first transforming it according to the "code_challenge_method" method
	//	specified by the client."
	if err := oauth2.VerifyPKCE(req.CodeVerifier, codeRec.PKCE); err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	resources, err := resolveTokenResources(client, codeRec.Resources, req.Resources)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	details := oauth2.CloneAuthorizationDetails(codeRec.AuthorizationDetails)
	if len(req.AuthorizationDetails) > 0 {
		if !client.AllowsAuthorizationDetails(req.AuthorizationDetails) {
			err := oauth2.NewError(oauth2.ErrInvalidAuthorizationDetails, "authorization_details type not allowed for client")
			recordSpanError(span, err)
			return nil, err
		}
		details = oauth2.CloneAuthorizationDetails(req.AuthorizationDetails)
	}
	auth := oauth2.AuthEvent{AuthTime: codeRec.AuthTime, ACR: codeRec.ACR}
	resp, accessHash, refreshHash, err := s.issueTokens(ctx, client, codeRec.Scope, codeRec.ResourceOwner, resources, true, req.DPoP, req.ClientCertificate, details, "", auth)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if codeRec.Scope.Contains(oauth2.ScopeOpenID) {
		idToken, errID := s.issueIDToken(client, codeRec)
		if errID != nil {
			recordSpanError(span, errID)
			return nil, errID
		}
		resp.IDToken = idToken
	}
	_ = s.Tokens.MarkCodeIssued(ctx, req.Code, oauth2.CodeIssueRecord{
		AccessTokenHash:  accessHash,
		RefreshTokenHash: refreshHash,
	})
	s.recordTokenMetric(ctx, string(oauth2.GrantAuthorizationCode), true)
	span.SetAttributes(attribute.String("client_id", client.ID))
	span.SetStatus(codes.Ok, "")
	return resp, nil
}

func (s *TokenService) issueIDToken(client *oauth2.Client, codeRec *oauth2.AuthorizationCode) (string, error) {
	if s.IDTokens == nil {
		return "", oauth2.NewError(oauth2.ErrServerError, "ID Token signing is not configured")
	}
	if s.Issuer == "" {
		return "", oauth2.NewError(oauth2.ErrServerError, "issuer is required for ID Tokens")
	}
	sub := codeRec.ResourceOwner
	if sub == "" {
		return "", oauth2.NewError(oauth2.ErrServerError, "ID Token requires an authenticated subject")
	}
	now := s.Clock.Now()
	ttl := s.Config.IDTokenTTL
	if ttl <= 0 {
		ttl = s.Config.AccessTokenTTL
	}
	claims := oauth2.BuildIDTokenClaims(s.Issuer, client.ID, sub, codeRec.Nonce, codeRec.AuthTime, now, now.Add(ttl), codeRec.AMR, codeRec.ACR, codeRec.SessionID)
	compact, err := s.IDTokens.SignIDToken(claims)
	if err != nil {
		return "", oauth2.NewError(oauth2.ErrServerError, "failed to sign ID Token")
	}
	return compact, nil
}

func (s *TokenService) clientCredentials(ctx context.Context, span telemetry.Span, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.TokenResponse, error) {
	client, err := s.authenticateClient(ctx, req, basicID, basicSecret)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	// RFC 6749 section 4.4 (https://www.rfc-editor.org/rfc/rfc6749#section-4.4):
	//
	//	"The client credentials grant type MUST only be used by confidential
	//	clients."
	if client.Type != oauth2.ClientConfidential {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "public clients may not use client credentials")
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsGrant(oauth2.GrantClientCredentials) {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "grant not allowed")
		recordSpanError(span, err)
		return nil, err
	}
	scope := req.Scope
	if len(scope) == 0 {
		scope = client.Scopes
	} else if !client.AllowsScope(scope) {
		err := oauth2.NewError(oauth2.ErrInvalidScope, "invalid scope")
		recordSpanError(span, err)
		return nil, err
	}
	resources, err := resolveTokenResources(client, nil, req.Resources)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	if !client.AllowsAuthorizationDetails(req.AuthorizationDetails) {
		err := oauth2.NewError(oauth2.ErrInvalidAuthorizationDetails, "authorization_details type not allowed for client")
		recordSpanError(span, err)
		return nil, err
	}
	resp, _, _, err := s.issueTokens(ctx, client, scope, "", resources, false, req.DPoP, req.ClientCertificate, req.AuthorizationDetails, "", oauth2.AuthEvent{})
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	s.recordTokenMetric(ctx, string(oauth2.GrantClientCredentials), true)
	span.SetAttributes(attribute.String("client_id", client.ID))
	span.SetStatus(codes.Ok, "")
	return resp, nil
}

func (s *TokenService) refreshToken(ctx context.Context, span telemetry.Span, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.TokenResponse, error) {
	client, err := s.authenticateClient(ctx, req, basicID, basicSecret)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsGrant(oauth2.GrantRefreshToken) {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "grant not allowed")
		recordSpanError(span, err)
		return nil, err
	}
	if req.RefreshToken == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "refresh_token is required")
		recordSpanError(span, err)
		return nil, err
	}

	refreshRec, err := s.Tokens.GetRefreshToken(ctx, req.RefreshToken)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	// RFC 6749 section 6 (https://www.rfc-editor.org/rfc/rfc6749#section-6):
	// refresh tokens are bound to the client to which they were issued (paraphrase).
	if refreshRec.ClientID != client.ID {
		err := oauth2.NewError(oauth2.ErrInvalidGrant, "refresh token mismatch")
		recordSpanError(span, err)
		return nil, err
	}

	// RFC 6749 section 6 (https://www.rfc-editor.org/rfc/rfc6749#section-6):
	//
	//	"The requested scope MUST NOT include any scope not originally granted
	//	by the resource owner, and if omitted is treated as equal to the scope
	//	originally granted by the resource owner."
	scope, ok := refreshRec.Scope.Narrow(req.Scope)
	if !ok {
		err := oauth2.NewError(oauth2.ErrInvalidScope, "scope exceeds original grant")
		recordSpanError(span, err)
		return nil, err
	}

	// RFC 9449 section 5 (https://www.rfc-editor.org/rfc/rfc9449#section-5):
	//
	//	"When an authorization server supporting DPoP issues a refresh token to
	//	a public client that presents a valid DPoP proof at the token endpoint,
	//	the refresh token MUST be bound to the respective public key. The
	//	binding MUST be validated when the refresh token is later presented to
	//	get new access tokens."
	if refreshRec.ConfirmationJKT != "" {
		if req.DPoP == nil || req.DPoP.Thumbprint != refreshRec.ConfirmationJKT {
			err := oauth2.NewError(oauth2.ErrInvalidDPoPProof, "refresh token requires matching DPoP proof")
			recordSpanError(span, err)
			return nil, err
		}
	}
	// RFC 8705 section 4 (https://www.rfc-editor.org/rfc/rfc8705#section-4):
	//
	//	"When the authorization server issues a refresh token to such a client,
	//	it SHOULD also bind the refresh token to the respective certificate and
	//	check the binding when the refresh token is presented to get new access
	//	tokens."
	if refreshRec.ConfirmationX5TS256 != "" {
		thumb := oauth2.CertificateSHA256Thumbprint(req.ClientCertificate)
		if thumb == "" || thumb != refreshRec.ConfirmationX5TS256 {
			err := oauth2.NewError(oauth2.ErrInvalidGrant, "refresh token requires matching client certificate")
			recordSpanError(span, err)
			return nil, err
		}
	}

	// RFC 9700 section 2.2 / 4.14 (https://www.rfc-editor.org/rfc/rfc9700#section-2.2):
	//
	//	"Refresh tokens for public clients MUST be sender-constrained or use
	//	refresh token rotation as described in Section 4.14."
	//
	// Rotate on every refresh by invalidating the presented refresh token before
	// issuing a replacement.
	_ = s.Tokens.DeleteRefreshToken(ctx, req.RefreshToken)

	resources, err := resolveTokenResources(client, refreshRec.Resources, req.Resources)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	details := oauth2.CloneAuthorizationDetails(refreshRec.AuthorizationDetails)
	if len(req.AuthorizationDetails) > 0 {
		if !client.AllowsAuthorizationDetails(req.AuthorizationDetails) {
			err := oauth2.NewError(oauth2.ErrInvalidAuthorizationDetails, "authorization_details type not allowed for client")
			recordSpanError(span, err)
			return nil, err
		}
		details = oauth2.CloneAuthorizationDetails(req.AuthorizationDetails)
	}
	auth := oauth2.AuthEvent{AuthTime: refreshRec.AuthTime, ACR: refreshRec.ACR}
	resp, _, _, err := s.issueTokens(ctx, client, scope, refreshRec.ResourceOwner, resources, true, req.DPoP, req.ClientCertificate, details, "", auth)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	s.recordTokenMetric(ctx, string(oauth2.GrantRefreshToken), true)
	span.SetAttributes(attribute.String("client_id", client.ID))
	span.SetStatus(codes.Ok, "")
	return resp, nil
}

func (s *TokenService) issueTokens(ctx context.Context, client *oauth2.Client, scope oauth2.Scope, owner string, resources []string, withRefresh bool, proof *oauth2.DPoPProof, clientCert *x509.Certificate, details []oauth2.AuthorizationDetail, actorSubject string, auth oauth2.AuthEvent) (*oauth2.TokenResponse, []byte, []byte, error) {
	now := s.Clock.Now()
	expiresAt := now.Add(s.Config.AccessTokenTTL)
	jkt := ""
	if proof != nil {
		jkt = proof.Thumbprint
	}
	x5t := ""
	// Prefer DPoP binding when both are present; otherwise bind to mTLS cert when requested/presented.
	if jkt == "" && clientCert != nil && (client.TLSCertificateBoundAccessTokens || client.UsesMTLSClientAuth() || client.FAPICIBA || s.Config.FAPICIBA) {
		x5t = oauth2.CertificateSHA256Thumbprint(clientCert)
	}

	details = oauth2.CloneAuthorizationDetails(details)
	accessPlain, err := s.issueAccessTokenValue(client, scope, owner, resources, now, expiresAt, jkt, x5t, details, actorSubject, auth)
	if err != nil {
		return nil, nil, nil, err
	}
	accessRec := &oauth2.AccessToken{
		TokenHash:            oauth2.HashToken(accessPlain),
		ClientID:             client.ID,
		Scope:                scope,
		ResourceOwner:        owner,
		Resources:            append([]string(nil), resources...),
		IssuedAt:             now,
		ExpiresAt:            expiresAt,
		ConfirmationJKT:      jkt,
		ConfirmationX5TS256:  x5t,
		AuthorizationDetails: details,
		ActorSubject:         actorSubject,
		AuthTime:             auth.AuthTime,
		ACR:                  auth.ACR,
	}

	var refreshPlain string
	var refreshHash []byte
	if withRefresh {
		refreshPlain, err = s.Generator.RefreshToken()
		if err != nil {
			return nil, nil, nil, oauth2.NewError(oauth2.ErrServerError, "token generation failed")
		}
		refreshHash = oauth2.HashToken(refreshPlain)
		accessRec.RefreshTokenHash = refreshHash
		refreshJKT := ""
		refreshX5T := ""
		// RFC 9449: bind refresh tokens issued to public clients when DPoP is used.
		if jkt != "" && client.Type == oauth2.ClientPublic {
			refreshJKT = jkt
		}
		// RFC 8705 §4: bind refresh tokens to the certificate for public/mTLS-bound clients.
		if x5t != "" && (client.Type == oauth2.ClientPublic || client.TLSCertificateBoundAccessTokens) {
			refreshX5T = x5t
		}
		refreshRec := &oauth2.RefreshToken{
			TokenHash:            refreshHash,
			ClientID:             client.ID,
			Scope:                scope,
			ResourceOwner:        owner,
			Resources:            append([]string(nil), resources...),
			IssuedAt:             now,
			ExpiresAt:            now.Add(s.Config.RefreshTokenTTL),
			ConfirmationJKT:      refreshJKT,
			ConfirmationX5TS256:  refreshX5T,
			AuthorizationDetails: oauth2.CloneAuthorizationDetails(details),
			AuthTime:             auth.AuthTime,
			ACR:                  auth.ACR,
		}
		if err := s.Tokens.SaveRefreshToken(ctx, refreshPlain, refreshRec); err != nil {
			return nil, nil, nil, oauth2.NewError(oauth2.ErrServerError, "failed to store refresh token")
		}
	}

	if err := s.Tokens.SaveAccessToken(ctx, accessPlain, accessRec); err != nil {
		return nil, nil, nil, oauth2.NewError(oauth2.ErrServerError, "failed to store access token")
	}

	// RFC 9449 section 5 (https://www.rfc-editor.org/rfc/rfc9449#section-5):
	//
	//	"A token_type of DPoP MUST be included in the access token response to
	//	signal to the client that the access token was bound to its DPoP key
	//	and can be used as described in Section 7.1."
	tokenType := "Bearer"
	if jkt != "" {
		tokenType = oauth2.TokenTypeDPoP
	}
	expiresIn := int64(s.Config.AccessTokenTTL.Seconds())
	return &oauth2.TokenResponse{
		AccessToken:  accessPlain,
		TokenType:    tokenType,
		ExpiresIn:    expiresIn,
		RefreshToken: refreshPlain,
		Scope:        scope.String(),
	}, accessRec.TokenHash, refreshHash, nil
}

func (s *TokenService) issueAccessTokenValue(client *oauth2.Client, scope oauth2.Scope, owner string, resources []string, now, expiresAt time.Time, jkt, x5t string, details []oauth2.AuthorizationDetail, actorSubject string, auth oauth2.AuthEvent) (string, error) {
	if !client.UsesJWTAccessTokens() {
		accessPlain, err := s.Generator.AccessToken()
		if err != nil {
			return "", oauth2.NewError(oauth2.ErrServerError, "token generation failed")
		}
		return accessPlain, nil
	}
	if s.AccessJWT == nil {
		return "", oauth2.NewError(oauth2.ErrServerError, "JWT access tokens are not configured")
	}
	if s.Issuer == "" {
		return "", oauth2.NewError(oauth2.ErrServerError, "issuer is required for JWT access tokens")
	}
	jti, err := s.Generator.AccessToken()
	if err != nil {
		return "", oauth2.NewError(oauth2.ErrServerError, "token generation failed")
	}
	claims := oauth2.BuildAccessTokenClaims(s.Issuer, client, scope, owner, resources, now, expiresAt, jti, auth)
	switch {
	case jkt != "":
		claims.Confirmation = jwt.ConfirmationJKT(jkt)
	case x5t != "":
		claims.Confirmation = &jwt.Confirmation{X5TSHA256: x5t}
	}
	if claims.Private == nil {
		claims.Private = map[string]any{}
	}
	if len(details) > 0 {
		claims.Private["authorization_details"] = details
	}
	if actorSubject != "" {
		claims.Private["act"] = map[string]any{"sub": actorSubject}
	}
	compact, err := s.AccessJWT.SignAccessToken(claims)
	if err != nil {
		return "", oauth2.NewError(oauth2.ErrServerError, "failed to sign JWT access token")
	}
	return compact, nil
}

func resolveTokenResources(client *oauth2.Client, granted, requested []string) ([]string, error) {
	parsed, err := oauth2.ParseResourceIndicators(requested)
	if err != nil {
		return nil, err
	}
	if !client.AllowsResources(parsed) {
		return nil, oauth2.NewError(oauth2.ErrInvalidTarget, "resource not allowed for client")
	}
	return oauth2.NarrowResources(granted, parsed)
}

func (s *TokenService) authenticateClient(ctx context.Context, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.Client, error) {
	return authenticateClientWithAssertions(ctx, s.Clients, s.Assertions, s.Issuer, req, basicID, basicSecret)
}

func (s *TokenService) assertionGrant(ctx context.Context, span telemetry.Span, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.TokenResponse, error) {
	client, err := s.authenticateClient(ctx, req, basicID, basicSecret)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsGrant(req.GrantType) {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "grant not allowed")
		recordSpanError(span, err)
		return nil, err
	}
	if s.Assertions == nil {
		err := oauth2.NewError(oauth2.ErrUnsupportedGrantType, "assertion grants are not configured")
		recordSpanError(span, err)
		return nil, err
	}
	tokenEndpoint := ""
	if s.Issuer != "" {
		tokenEndpoint = strings.TrimRight(s.Issuer, "/") + "/token"
	}
	claims, err := s.Assertions.Verify(string(req.GrantType), req.Assertion, oauth2.AssertionForGrant, oauth2.AssertionValidateOptions{
		ExpectedAudiences: oauth2.AssertionAudiencesForAS(s.Issuer, tokenEndpoint),
		RequireSubject:    true,
		InvalidCode:       oauth2.ErrInvalidGrant,
	})
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	scope := req.Scope
	if len(scope) == 0 {
		scope = client.Scopes
	} else if !client.AllowsScope(scope) {
		err := oauth2.NewError(oauth2.ErrInvalidScope, "invalid scope")
		recordSpanError(span, err)
		return nil, err
	}
	resources, err := resolveTokenResources(client, nil, req.Resources)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsAuthorizationDetails(req.AuthorizationDetails) {
		err := oauth2.NewError(oauth2.ErrInvalidAuthorizationDetails, "authorization_details type not allowed for client")
		recordSpanError(span, err)
		return nil, err
	}
	resp, _, _, err := s.issueTokens(ctx, client, scope, claims.Subject, resources, false, req.DPoP, req.ClientCertificate, req.AuthorizationDetails, "", oauth2.AuthEvent{})
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	s.recordTokenMetric(ctx, string(req.GrantType), true)
	span.SetAttributes(attribute.String("client_id", client.ID), attribute.String("assertion_sub", claims.Subject))
	span.SetStatus(codes.Ok, "")
	return resp, nil
}

func (s *TokenService) deviceCode(ctx context.Context, span telemetry.Span, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.TokenResponse, error) {
	client, err := s.authenticateClient(ctx, req, basicID, basicSecret)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsGrant(oauth2.GrantDeviceCode) {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "grant not allowed")
		recordSpanError(span, err)
		return nil, err
	}
	if req.DeviceCode == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "device_code is required")
		recordSpanError(span, err)
		return nil, err
	}
	if s.Devices == nil {
		err := oauth2.NewError(oauth2.ErrServerError, "device store not configured")
		recordSpanError(span, err)
		return nil, err
	}

	// RFC 8628 section 3.5 (https://www.rfc-editor.org/rfc/rfc8628#section-3.5):
	// enforce minimum polling interval and return slow_down, expired_token,
	// access_denied, or authorization_pending as appropriate.
	//
	//	"slow_down: A variant of "authorization_pending", the authorization
	//	request is still pending and polling should continue, but the interval
	//	MUST be increased by 5 seconds for this and all subsequent requests."
	now := s.Clock.Now()
	_, tooFast, err := s.Devices.RecordPoll(ctx, req.DeviceCode, now)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if tooFast {
		err := oauth2.NewError(oauth2.ErrSlowDown, "slow down polling")
		recordSpanError(span, err)
		return nil, err
	}

	rec, err := s.Devices.GetByDeviceCode(ctx, req.DeviceCode)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if rec.ClientID != client.ID {
		err := oauth2.NewError(oauth2.ErrInvalidGrant, "device code mismatch")
		recordSpanError(span, err)
		return nil, err
	}
	if now.After(rec.ExpiresAt) || rec.Consumed {
		err := oauth2.NewError(oauth2.ErrExpiredToken, "device code expired")
		recordSpanError(span, err)
		return nil, err
	}
	if rec.Denied {
		err := oauth2.NewError(oauth2.ErrAccessDenied, "authorization denied")
		recordSpanError(span, err)
		return nil, err
	}
	if !rec.Approved {
		err := oauth2.NewError(oauth2.ErrAuthorizationPending, "authorization pending")
		recordSpanError(span, err)
		return nil, err
	}

	resources, err := resolveTokenResources(client, rec.Resources, req.Resources)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	resp, _, _, err := s.issueTokens(ctx, client, rec.Scope, rec.ResourceOwner, resources, true, req.DPoP, req.ClientCertificate, nil, "", oauth2.AuthEvent{})
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	_ = s.Devices.ConsumeDevice(ctx, req.DeviceCode)
	s.recordTokenMetric(ctx, string(oauth2.GrantDeviceCode), true)
	span.SetAttributes(attribute.String("client_id", client.ID))
	span.SetStatus(codes.Ok, "")
	return resp, nil
}

func (s *TokenService) cibaGrant(ctx context.Context, span telemetry.Span, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.TokenResponse, error) {
	client, err := s.authenticateClient(ctx, req, basicID, basicSecret)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsGrant(oauth2.GrantCIBA) {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "grant not allowed")
		recordSpanError(span, err)
		return nil, err
	}
	// FAPI-CIBA profile: require confidential client authentication and
	// sender-constrained tokens (DPoP or mTLS) on the token endpoint (paraphrase).
	if s.Config.FAPICIBA || client.FAPICIBA {
		if err := oauth2.ValidateFAPICIBAClient(client); err != nil {
			recordSpanError(span, err)
			return nil, err
		}
		if err := oauth2.ValidateFAPICIBASenderConstrained(req.DPoP, req.ClientCertificate); err != nil {
			recordSpanError(span, err)
			return nil, err
		}
	}
	if req.AuthReqID == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "auth_req_id is required")
		recordSpanError(span, err)
		return nil, err
	}
	if s.CIBA == nil {
		err := oauth2.NewError(oauth2.ErrServerError, "CIBA store not configured")
		recordSpanError(span, err)
		return nil, err
	}

	now := s.Clock.Now()
	_, tooFast, err := s.CIBA.RecordPoll(ctx, req.AuthReqID, now)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if tooFast {
		err := oauth2.NewError(oauth2.ErrSlowDown, "slow down polling")
		recordSpanError(span, err)
		return nil, err
	}

	rec, err := s.CIBA.GetByAuthReqID(ctx, req.AuthReqID)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if rec.ClientID != client.ID {
		err := oauth2.NewError(oauth2.ErrInvalidGrant, "auth_req_id mismatch")
		recordSpanError(span, err)
		return nil, err
	}
	if now.After(rec.ExpiresAt) || rec.Consumed {
		err := oauth2.NewError(oauth2.ErrExpiredToken, "auth_req_id expired")
		recordSpanError(span, err)
		return nil, err
	}
	if rec.Denied {
		err := oauth2.NewError(oauth2.ErrAccessDenied, "authorization denied")
		recordSpanError(span, err)
		return nil, err
	}
	if !rec.Approved {
		err := oauth2.NewError(oauth2.ErrAuthorizationPending, "authorization pending")
		recordSpanError(span, err)
		return nil, err
	}

	resources, err := resolveTokenResources(client, rec.Resources, req.Resources)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	auth := oauth2.AuthEvent{AuthTime: rec.AuthTime, ACR: rec.ACR}
	resp, _, _, err := s.issueTokens(ctx, client, rec.Scope, rec.ResourceOwner, resources, true, req.DPoP, req.ClientCertificate, nil, "", auth)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if rec.Scope.Contains(oauth2.ScopeOpenID) {
		codeRec := &oauth2.AuthorizationCode{
			ResourceOwner: rec.ResourceOwner,
			Nonce:         rec.Nonce,
			AuthTime:      rec.AuthTime,
			AMR:           rec.AMR,
			ACR:           rec.ACR,
			Scope:         rec.Scope,
		}
		if s.Sessions != nil {
			sid, errSess := s.Sessions.EnsureSession(ctx, rec.ResourceOwner)
			if errSess != nil {
				recordSpanError(span, errSess)
				return nil, oauth2.NewError(oauth2.ErrServerError, "failed to create session")
			}
			if err := s.Sessions.BindClient(ctx, sid, client.ID); err != nil {
				recordSpanError(span, err)
				return nil, oauth2.NewError(oauth2.ErrServerError, "failed to bind session client")
			}
			codeRec.SessionID = sid
		}
		idToken, errID := s.issueIDToken(client, codeRec)
		if errID != nil {
			recordSpanError(span, errID)
			return nil, errID
		}
		resp.IDToken = idToken
	}
	_ = s.CIBA.ConsumeAuthReq(ctx, req.AuthReqID)
	s.recordTokenMetric(ctx, string(oauth2.GrantCIBA), true)
	span.SetAttributes(attribute.String("client_id", client.ID))
	span.SetStatus(codes.Ok, "")
	return resp, nil
}

// ParseBasicAuth decodes HTTP Basic client password authentication credentials
// from an Authorization header per RFC 6749 section 2.3.1
// (https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1).
//
// RFC 6749 section 2.3.1:
//
//	"The client identifier is encoded using the
//	"application/x-www-form-urlencoded" encoding algorithm per Appendix B,
//	and the encoded value is used as the username; the client password is
//	encoded using the same algorithm and used as the password."
//
// If URL-unescaping fails for non-conformant clients, ParseBasicAuth falls back
// to the raw decoded username and password pair.
func ParseBasicAuth(authHeader string) (clientID, clientSecret string, ok bool) {
	const prefix = "Basic "
	if !strings.HasPrefix(authHeader, prefix) {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(authHeader[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	id, err1 := url.QueryUnescape(parts[0])
	sec, err2 := url.QueryUnescape(parts[1])
	if err1 != nil || err2 != nil {
		return parts[0], parts[1], true
	}
	return id, sec, true
}

func (s *TokenService) recordTokenMetric(ctx context.Context, grantType string, success bool) {
	if s.Instrument != nil {
		s.Instrument.RecordTokenIssued(ctx, grantType, success)
	}
}

func (s *TokenService) tracer() telemetry.Tracer {
	if s.Instrument != nil {
		return s.Instrument.Tracer
	}
	return telemetry.NopTracer{}
}

func recordSpanError(span telemetry.Span, err error) {
	oe := oauth2.AsOAuthError(err)
	span.RecordError(err)
	span.SetAttributes(attribute.String("error", string(oe.Code)))
	span.SetStatus(codes.Error, oe.Error())
}
