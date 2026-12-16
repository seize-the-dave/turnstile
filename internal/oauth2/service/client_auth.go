package service

import (
	"context"
	"strings"

	"go-auth/internal/oauth2"
)

// authenticateClientStatic authenticates a client using HTTP Basic, form body
// client_secret, or mTLS certificate authentication without assertion profiles
// (RFC 6749 section 2.3, https://www.rfc-editor.org/rfc/rfc6749#section-2.3;
// RFC 8705 section 2, https://www.rfc-editor.org/rfc/rfc8705#section-2).
func authenticateClientStatic(ctx context.Context, clients oauth2.ClientStore, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.Client, error) {
	return authenticateClientWithAssertions(ctx, clients, nil, "", req, basicID, basicSecret)
}

// authenticateClientWithAssertions authenticates an OAuth 2.0 client using
// HTTP Basic (RFC 6749 section 2.3.1), request-body credentials, mutual-TLS
// client certificates (RFC 8705 section 2), or RFC 7521/7522/7523 client
// assertions.
func authenticateClientWithAssertions(ctx context.Context, clients oauth2.ClientStore, assertions *oauth2.AssertionRegistry, issuer string, req oauth2.TokenRequest, basicID, basicSecret string) (*oauth2.Client, error) {
	hasBasic := basicID != "" || basicSecret != ""
	hasBodySecret := req.ClientID != "" && req.ClientSecret != ""
	hasAssertion := req.ClientAssertion != "" || req.ClientAssertionType != ""
	authMethods := 0
	if hasBasic {
		authMethods++
	}
	if hasBodySecret {
		authMethods++
	}
	if hasAssertion {
		authMethods++
	}
	if req.ClientCertificate != nil {
		// Certificate may accompany assertion-less mTLS clients only.
	}
	// RFC 6749 section 2.3 (https://www.rfc-editor.org/rfc/rfc6749#section-2.3):
	//
	//	"The client MUST NOT use more than one authentication method in each
	//	request."
	if authMethods > 1 {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "multiple authentication methods")
	}

	if hasAssertion {
		return authenticateClientAssertion(ctx, clients, assertions, issuer, req)
	}

	clientID := req.ClientID
	clientSecret := req.ClientSecret
	if hasBasic {
		clientID = basicID
		clientSecret = basicSecret
	}
	if clientID == "" {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client authentication failed")
	}

	client, err := clients.GetClient(ctx, clientID)
	if err != nil {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client authentication failed")
	}

	// RFC 8705 section 2 (https://www.rfc-editor.org/rfc/rfc8705#section-2):
	// clients registered for tls_client_auth or self_signed_tls_client_auth must
	// authenticate solely via their X.509 certificate, not client_secret
	// (paraphrase).
	if client.UsesMTLSClientAuth() {
		if hasBasic || req.ClientSecret != "" {
			return nil, oauth2.NewError(oauth2.ErrInvalidClient, "multiple authentication methods")
		}
		if err := oauth2.ValidateClientCertificateAuth(client, req.ClientCertificate); err != nil {
			return nil, err
		}
		return client, nil
	}

	// Clients configured for private_key_jwt or client_secret_jwt must present a
	// client_assertion (RFC 7523 section 2.2,
	// https://www.rfc-editor.org/rfc/rfc7523#section-2.2).
	if client.UsesAssertionClientAuth() {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client assertion required")
	}

	// RFC 6749 section 2.3.1 (https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1)
	// and ARCHITECTURE.md: confidential clients must authenticate; compare the
	// hashed secret in constant time to prevent timing side-channels.
	if client.Type == oauth2.ClientConfidential {
		if !oauth2.SecretEqual(clientSecret, client.SecretHash) {
			return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client authentication failed")
		}
	}
	return client, nil
}

// authenticateClientAssertion verifies an RFC 7521 client assertion
// (https://www.rfc-editor.org/rfc/rfc7521#section-4.2) using RFC 7523 JWT or
// RFC 7522 SAML 2.0 profiles, enforcing RFC 10070 sole-issuer audience rules
// for JWT client authentication.
func authenticateClientAssertion(ctx context.Context, clients oauth2.ClientStore, assertions *oauth2.AssertionRegistry, issuer string, req oauth2.TokenRequest) (*oauth2.Client, error) {
	if req.ClientAssertion == "" || req.ClientAssertionType == "" {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client_assertion and client_assertion_type are required")
	}
	if assertions == nil {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "assertion client authentication is not configured")
	}
	if issuer == "" {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "issuer is required for assertion client authentication")
	}
	opts := oauth2.AssertionValidateOptions{
		RequireSubject: true,
		InvalidCode:    oauth2.ErrInvalidClient,
	}
	switch req.ClientAssertionType {
	case oauth2.ClientAssertionTypeJWTBearer:
		// RFC 10070 section 4 (https://www.rfc-editor.org/rfc/rfc10070#section-4),
		// updating RFC 7523 section 3:
		//
		//	"For client authentication, the "aud" (audience) claim value MUST use
		//	the issuer identifier [RFC8414] of the authorization server as its sole
		//	value."
		//
		//	"The authorization server MUST reject any JWT that does not contain
		//	its issuer identifier as its sole audience value."
		opts.RequireSoleAudience = oauth2.IssuerAudience(issuer)
	default:
		// RFC 7522 section 3 (https://www.rfc-editor.org/rfc/rfc7522#section-3)
		// as updated by RFC 10070 section 3: audience may be issuer or token endpoint.
		tokenEndpoint := strings.TrimRight(issuer, "/") + "/token"
		opts.ExpectedAudiences = oauth2.AssertionAudiencesForAS(issuer, tokenEndpoint)
	}
	claims, err := assertions.Verify(req.ClientAssertionType, req.ClientAssertion, oauth2.AssertionForClientAuth, opts)
	if err != nil {
		// Normalize profile errors to invalid_client for client authentication.
		oe := oauth2.AsOAuthError(err)
		if oe.Code == oauth2.ErrInvalidGrant || oe.Code == oauth2.ErrInvalidRequest {
			return nil, oauth2.NewError(oauth2.ErrInvalidClient, oe.Description)
		}
		return nil, err
	}

	clientID := req.ClientID
	if clientID == "" {
		clientID = claims.Subject
	}
	if clientID == "" {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client authentication failed")
	}
	// RFC 7523 section 3 (https://www.rfc-editor.org/rfc/rfc7523#section-3):
	// the assertion subject must identify the authenticating client (paraphrase).
	if claims.Subject != "" && claims.Subject != clientID {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "assertion subject mismatch")
	}
	// RFC 7523 section 3 (https://www.rfc-editor.org/rfc/rfc7523#section-3):
	// JWT client assertions are self-issued (iss == client_id), whereas RFC 7522
	// SAML client assertions are typically issued by an IdP (iss != client_id).
	if req.ClientAssertionType == oauth2.ClientAssertionTypeJWTBearer && claims.Issuer != "" && claims.Issuer != clientID {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "assertion issuer mismatch")
	}

	client, err := clients.GetClient(ctx, clientID)
	if err != nil {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "client authentication failed")
	}
	return client, nil
}
