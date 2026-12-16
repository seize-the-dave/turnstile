package service

import (
	"context"
	"net/url"
	"strings"
	"time"

	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// RegistrationService handles OAuth 2.0 Dynamic Client Registration (RFC 7591,
// https://www.rfc-editor.org/rfc/rfc7591) and Dynamic Client Registration
// Management (RFC 7592, https://www.rfc-editor.org/rfc/rfc7592).
//
// Invariants:
//   - Clients and Clock must be non-nil before calling methods on RegistrationService.
//   - Registration access tokens and client secrets are stored hashed (SHA-256)
//     and compared in constant time.
//   - Struct fields are read-only after initialization.
//
// Concurrency: RegistrationService is safe for concurrent use by multiple
// goroutines, provided the injected ClientStore and TokenStore are
// concurrency-safe.
type RegistrationService struct {
	// Clients persists dynamically registered clients and handles updates/deletes.
	Clients oauth2.ClientStore
	// Tokens optionally revokes all tokens issued to a client when it is deleted
	// via RFC 7592 section 2.3.
	Tokens oauth2.TokenStore
	// Clock supplies the current time for client_id_issued_at timestamps.
	Clock oauth2.Clock
	// Issuer is the canonical issuer URL used to construct registration_client_uri.
	Issuer string
	// Policy controls open vs initial-access-token registration (RFC 7591 section 3.1.1).
	Policy oauth2.RegistrationPolicy
	// Instrument optionally attaches OpenTelemetry tracing.
	Instrument *telemetry.Instrumentation
}

// Register validates client metadata, enforces the initial access token policy
// (RFC 7591 section 3.1.1, https://www.rfc-editor.org/rfc/rfc7591#section-3.1.1),
// issues client_id, optional client_secret, and a registration_access_token,
// and persists the client (RFC 7591 sections 3.1 and 3.2,
// https://www.rfc-editor.org/rfc/rfc7591#section-3.1).
func (s *RegistrationService) Register(ctx context.Context, req oauth2.RegistrationRequest, bearerToken string) (*oauth2.RegistrationResponse, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "RegistrationService.Register")
	defer span.End()

	// RFC 7591 section 3.1.1 (https://www.rfc-editor.org/rfc/rfc7591#section-3.1.1):
	// enforce initial access token policy when open registration is disabled.
	if !s.Policy.AllowsBearer(bearerToken) {
		err := oauth2.NewError(oauth2.ErrInvalidToken, "initial access token required")
		recordSpanError(span, err)
		return nil, err
	}

	if strings.TrimSpace(req.SoftwareStatement) != "" {
		err := oauth2.NewError(oauth2.ErrInvalidSoftwareStatement, "software_statement is not supported")
		recordSpanError(span, err)
		return nil, err
	}

	client, plainSecret, err := buildRegisteredClient(req, "", s.Clock.Now())
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	regToken, err := oauth2.SecureRandomString(128)
	if err != nil {
		err = oauth2.NewError(oauth2.ErrServerError, "failed to issue registration access token")
		recordSpanError(span, err)
		return nil, err
	}
	client.RegistrationAccessTokenHash = oauth2.HashToken(regToken)

	if err := s.Clients.SaveClient(ctx, client); err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	resp := registrationResponseFromClient(client, plainSecret, regToken, s.Issuer)
	span.SetAttributes(attribute.String("oauth.client_id", client.ID))
	span.SetStatus(codes.Ok, "")
	return resp, nil
}

// Read returns the current configuration for a dynamically registered client
// (RFC 7592 section 2.1, https://www.rfc-editor.org/rfc/rfc7592#section-2.1).
//
// It authenticates the caller with the registration access token and rotates
// that token on success so the response contains a fresh Bearer credential
// without re-exposing the stored client_secret.
func (s *RegistrationService) Read(ctx context.Context, clientID, bearerToken string) (*oauth2.RegistrationResponse, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "RegistrationService.Read")
	defer span.End()

	client, err := s.authenticateRegistrationAccess(ctx, clientID, bearerToken)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	regToken, err := rotateRegistrationAccessToken(client)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if err := s.Clients.SaveClient(ctx, client); err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	// Do not re-issue client_secret on read; client already holds it.
	resp := registrationResponseFromClient(client, "", regToken, s.Issuer)
	span.SetAttributes(attribute.String("oauth.client_id", client.ID))
	span.SetStatus(codes.Ok, "")
	return resp, nil
}

// Update replaces the metadata of a dynamically registered client and rotates
// its registration access token and (for confidential clients) client_secret
// (RFC 7592 section 2.2, https://www.rfc-editor.org/rfc/rfc7592#section-2.2).
func (s *RegistrationService) Update(ctx context.Context, clientID string, req oauth2.RegistrationUpdateRequest, bearerToken string) (*oauth2.RegistrationResponse, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "RegistrationService.Update")
	defer span.End()

	existing, err := s.authenticateRegistrationAccess(ctx, clientID, bearerToken)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	if strings.TrimSpace(req.ClientID) == "" {
		err := oauth2.NewError(oauth2.ErrInvalidClientMetadata, "client_id is required")
		recordSpanError(span, err)
		return nil, err
	}
	if req.ClientID != clientID {
		err := oauth2.NewError(oauth2.ErrInvalidClientMetadata, "client_id must match path")
		recordSpanError(span, err)
		return nil, err
	}
	if req.ClientSecret != "" && !oauth2.SecretEqual(req.ClientSecret, existing.SecretHash) {
		err := oauth2.NewError(oauth2.ErrInvalidClientMetadata, "client_secret does not match")
		recordSpanError(span, err)
		return nil, err
	}
	if strings.TrimSpace(req.SoftwareStatement) != "" {
		err := oauth2.NewError(oauth2.ErrInvalidSoftwareStatement, "software_statement is not supported")
		recordSpanError(span, err)
		return nil, err
	}

	issuedAt := existing.ClientIDIssuedAt
	if issuedAt.IsZero() {
		issuedAt = s.Clock.Now()
	}
	updated, plainSecret, err := buildRegisteredClient(req.RegistrationRequest, clientID, issuedAt)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	preserveStaticClientFields(updated, existing)

	regToken, err := rotateRegistrationAccessToken(updated)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if err := s.Clients.SaveClient(ctx, updated); err != nil {
		recordSpanError(span, err)
		return nil, err
	}

	resp := registrationResponseFromClient(updated, plainSecret, regToken, s.Issuer)
	span.SetAttributes(attribute.String("oauth.client_id", updated.ID))
	span.SetStatus(codes.Ok, "")
	return resp, nil
}

// Delete deprovisions a dynamically registered client and revokes all tokens
// issued to it (RFC 7592 section 2.3 and section 5,
// https://www.rfc-editor.org/rfc/rfc7592#section-2.3).
//
// RFC 7592 section 5:
//
//	"If a client is deprovisioned from a server, any outstanding
//	registration access token for that client MUST be invalidated at the
//	same time."
func (s *RegistrationService) Delete(ctx context.Context, clientID, bearerToken string) error {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "RegistrationService.Delete")
	defer span.End()

	if _, err := s.authenticateRegistrationAccess(ctx, clientID, bearerToken); err != nil {
		recordSpanError(span, err)
		return err
	}
	if s.Tokens != nil {
		if err := s.Tokens.RevokeClientTokens(ctx, clientID); err != nil {
			recordSpanError(span, err)
			return err
		}
	}
	if err := s.Clients.DeleteClient(ctx, clientID); err != nil {
		recordSpanError(span, err)
		return err
	}
	span.SetAttributes(attribute.String("oauth.client_id", clientID))
	span.SetStatus(codes.Ok, "")
	return nil
}

// authenticateRegistrationAccess validates the Bearer registration access token
// against the client's stored SHA-256 hash in constant time (RFC 7592 sections
// 2.1 through 2.3, https://www.rfc-editor.org/rfc/rfc7592#section-2.1).
//
// RFC 7592 section 2.1:
//
//	"If the client does not exist on this server, the server MUST respond
//	with HTTP 401 Unauthorized and the registration access token used to
//	make this request SHOULD be immediately revoked."
func (s *RegistrationService) authenticateRegistrationAccess(ctx context.Context, clientID, bearerToken string) (*oauth2.Client, error) {
	if bearerToken == "" {
		return nil, oauth2.NewError(oauth2.ErrInvalidToken, "registration access token required")
	}
	client, err := s.Clients.GetClient(ctx, clientID)
	if err != nil {
		// RFC 7592: unknown client → 401.
		return nil, oauth2.NewError(oauth2.ErrInvalidToken, "invalid registration access token")
	}
	if len(client.RegistrationAccessTokenHash) == 0 || !oauth2.SecretEqual(bearerToken, client.RegistrationAccessTokenHash) {
		return nil, oauth2.NewError(oauth2.ErrInvalidToken, "invalid registration access token")
	}
	return client, nil
}

func rotateRegistrationAccessToken(client *oauth2.Client) (string, error) {
	regToken, err := oauth2.SecureRandomString(128)
	if err != nil {
		return "", oauth2.NewError(oauth2.ErrServerError, "failed to issue registration access token")
	}
	client.RegistrationAccessTokenHash = oauth2.HashToken(regToken)
	return regToken, nil
}

func preserveStaticClientFields(dst, src *oauth2.Client) {
	dst.AccessTokenFormat = src.AccessTokenFormat
	dst.AccessTokenAudiences = append([]string(nil), src.AccessTokenAudiences...)
	dst.Resources = append([]string(nil), src.Resources...)
	dst.AuthorizationDetailTypes = append([]string(nil), src.AuthorizationDetailTypes...)
	dst.RequiredAMR = append([]string(nil), src.RequiredAMR...)
	dst.JWKS = src.JWKS
	dst.RequestObjectSigningAlgs = append([]string(nil), src.RequestObjectSigningAlgs...)
	dst.TLSClientAuthSubjectDN = src.TLSClientAuthSubjectDN
	dst.TLSClientAuthSANDNS = src.TLSClientAuthSANDNS
	dst.TLSClientAuthSANURI = src.TLSClientAuthSANURI
	dst.TLSClientAuthSANIP = src.TLSClientAuthSANIP
	dst.TLSClientAuthSANEmail = src.TLSClientAuthSANEmail
	dst.TLSClientCertificateThumbprints = append([]string(nil), src.TLSClientCertificateThumbprints...)
	dst.TLSCertificateBoundAccessTokens = src.TLSCertificateBoundAccessTokens
}

func buildRegisteredClient(req oauth2.RegistrationRequest, existingID string, issuedAt time.Time) (*oauth2.Client, string, error) {
	appType, err := parseRegistrationApplicationType(req.ApplicationType)
	if err != nil {
		return nil, "", err
	}

	authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "client_secret_basic"
	}

	ctype, err := clientTypeForAuthMethod(authMethod)
	if err != nil {
		return nil, "", err
	}
	if appType == oauth2.ApplicationTypeNative && ctype != oauth2.ClientPublic {
		return nil, "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, "application_type native requires token_endpoint_auth_method none")
	}

	grants, err := parseRegistrationGrantTypes(req.GrantTypes)
	if err != nil {
		return nil, "", err
	}
	if err := validateRegistrationResponseTypes(req.ResponseTypes, grants); err != nil {
		return nil, "", err
	}

	redirects := append([]string(nil), req.RedirectURIs...)
	if grantsHas(grants, oauth2.GrantAuthorizationCode) && len(redirects) == 0 {
		return nil, "", oauth2.NewError(oauth2.ErrInvalidRedirectURI, "redirect_uris required for authorization_code grant")
	}
	for _, uri := range redirects {
		if err := oauth2.ValidateRegisteredRedirectURI(uri, appType); err != nil {
			return nil, "", oauth2.NewError(oauth2.ErrInvalidRedirectURI, err.Error())
		}
	}
	postLogout := append([]string(nil), req.PostLogoutRedirectURIs...)
	for _, uri := range postLogout {
		if err := oauth2.ValidateRegisteredRedirectURI(uri, appType); err != nil {
			return nil, "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, "post_logout_redirect_uris: "+err.Error())
		}
	}
	frontChannelURI := strings.TrimSpace(req.FrontChannelLogoutURI)
	if frontChannelURI != "" {
		if err := oauth2.ValidateFrontChannelLogoutURI(frontChannelURI, redirects, ctype); err != nil {
			return nil, "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, err.Error())
		}
	}
	frontChannelSessionRequired := false
	if req.FrontChannelLogoutSessionRequired != nil {
		frontChannelSessionRequired = *req.FrontChannelLogoutSessionRequired
	}
	backChannelURI := strings.TrimSpace(req.BackChannelLogoutURI)
	if backChannelURI != "" {
		if err := oauth2.ValidateBackChannelLogoutURI(backChannelURI); err != nil {
			return nil, "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, err.Error())
		}
	}
	backChannelSessionRequired := false
	if req.BackChannelLogoutSessionRequired != nil {
		backChannelSessionRequired = *req.BackChannelLogoutSessionRequired
	}

	scope := oauth2.ParseScope(req.Scope)
	if len(scope) == 0 {
		return nil, "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, "scope is required")
	}

	clientID := existingID
	if clientID == "" {
		clientID, err = oauth2.SecureRandomString(128)
		if err != nil {
			return nil, "", oauth2.NewError(oauth2.ErrServerError, "failed to issue client_id")
		}
	}

	var secret string
	var secretHash []byte
	if ctype == oauth2.ClientConfidential {
		secret, err = oauth2.SecureRandomString(128)
		if err != nil {
			return nil, "", oauth2.NewError(oauth2.ErrServerError, "failed to issue client_secret")
		}
		secretHash = oauth2.HashToken(secret)
	}

	return &oauth2.Client{
		ID:                                clientID,
		SecretHash:                        secretHash,
		Type:                              ctype,
		ApplicationType:                   appType,
		RedirectURIs:                      redirects,
		PostLogoutRedirectURIs:            postLogout,
		FrontChannelLogoutURI:             frontChannelURI,
		FrontChannelLogoutSessionRequired: frontChannelSessionRequired,
		BackChannelLogoutURI:              backChannelURI,
		BackChannelLogoutSessionRequired:  backChannelSessionRequired,
		GrantTypes:                        grants,
		Scopes:                            scope,
		TokenEndpointAuthMethod:           authMethod,
		ClientIDIssuedAt:                  issuedAt,
		ClientName:                        strings.TrimSpace(req.ClientName),
		ClientURI:                         strings.TrimSpace(req.ClientURI),
		LogoURI:                           strings.TrimSpace(req.LogoURI),
		Contacts:                          append([]string(nil), req.Contacts...),
		TosURI:                            strings.TrimSpace(req.TosURI),
		PolicyURI:                         strings.TrimSpace(req.PolicyURI),
		JWKSURI:                           strings.TrimSpace(req.JWKSURI),
		SoftwareID:                        strings.TrimSpace(req.SoftwareID),
		SoftwareVersion:                   strings.TrimSpace(req.SoftwareVersion),
	}, secret, nil
}

func registrationResponseFromClient(client *oauth2.Client, plainSecret, regToken, issuer string) *oauth2.RegistrationResponse {
	resp := &oauth2.RegistrationResponse{
		ClientID:                          client.ID,
		ClientSecret:                      plainSecret,
		ClientSecretExpiresAt:             0,
		RegistrationAccessToken:           regToken,
		RegistrationClientURI:             registrationClientURI(issuer, client.ID),
		RedirectURIs:                      append([]string(nil), client.RedirectURIs...),
		PostLogoutRedirectURIs:            append([]string(nil), client.PostLogoutRedirectURIs...),
		FrontChannelLogoutURI:             client.FrontChannelLogoutURI,
		FrontChannelLogoutSessionRequired: client.FrontChannelLogoutSessionRequired,
		BackChannelLogoutURI:              client.BackChannelLogoutURI,
		BackChannelLogoutSessionRequired:  client.BackChannelLogoutSessionRequired,
		TokenEndpointAuthMethod:           effectiveAuthMethod(client),
		GrantTypes:                        grantTypesToStrings(client.GrantTypes),
		ResponseTypes:                     responseTypesForGrants(client.GrantTypes),
		ClientName:                        client.ClientName,
		ClientURI:                         client.ClientURI,
		LogoURI:                           client.LogoURI,
		Scope:                             client.Scopes.String(),
		Contacts:                          append([]string(nil), client.Contacts...),
		TosURI:                            client.TosURI,
		PolicyURI:                         client.PolicyURI,
		JWKSURI:                           client.JWKSURI,
		SoftwareID:                        client.SoftwareID,
		SoftwareVersion:                   client.SoftwareVersion,
	}
	if !client.ClientIDIssuedAt.IsZero() {
		resp.ClientIDIssuedAt = client.ClientIDIssuedAt.Unix()
	}
	if client.ApplicationType != "" {
		resp.ApplicationType = string(client.ApplicationType)
	}
	return resp
}

func responseTypesForGrants(grants []oauth2.GrantType) []string {
	if grantsHas(grants, oauth2.GrantAuthorizationCode) {
		return []string{string(oauth2.ResponseTypeCode)}
	}
	return nil
}

func parseRegistrationApplicationType(s string) (oauth2.ApplicationType, error) {
	switch oauth2.ApplicationType(strings.TrimSpace(s)) {
	case "":
		return "", nil
	case oauth2.ApplicationTypeNative:
		return oauth2.ApplicationTypeNative, nil
	case oauth2.ApplicationTypeWeb:
		return oauth2.ApplicationTypeWeb, nil
	default:
		return "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, "invalid application_type")
	}
}

func clientTypeForAuthMethod(method string) (oauth2.ClientType, error) {
	switch method {
	case "none":
		return oauth2.ClientPublic, nil
	case "client_secret_basic", "client_secret_post":
		return oauth2.ClientConfidential, nil
	case oauth2.ClientAuthPrivateKeyJWT, oauth2.ClientAuthClientSecretJWT,
		oauth2.ClientAuthTLSClientAuth, oauth2.ClientAuthSelfSignedTLSClientAuth:
		return "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, "token_endpoint_auth_method requires static client configuration")
	default:
		return "", oauth2.NewError(oauth2.ErrInvalidClientMetadata, "unsupported token_endpoint_auth_method")
	}
}

func parseRegistrationGrantTypes(in []string) ([]oauth2.GrantType, error) {
	if len(in) == 0 {
		return []oauth2.GrantType{oauth2.GrantAuthorizationCode}, nil
	}
	out := make([]oauth2.GrantType, 0, len(in))
	seen := make(map[oauth2.GrantType]struct{}, len(in))
	for _, raw := range in {
		gt := oauth2.GrantType(strings.TrimSpace(raw))
		switch gt {
		case oauth2.GrantAuthorizationCode, oauth2.GrantClientCredentials, oauth2.GrantRefreshToken,
			oauth2.GrantDeviceCode, oauth2.GrantCIBA, oauth2.GrantTypeJWTBearer, oauth2.GrantTypeSAML2Bearer, oauth2.GrantTypeTokenExchange:
			if _, ok := seen[gt]; ok {
				continue
			}
			seen[gt] = struct{}{}
			out = append(out, gt)
		default:
			return nil, oauth2.NewError(oauth2.ErrInvalidClientMetadata, "unsupported grant_type")
		}
	}
	return out, nil
}

func validateRegistrationResponseTypes(in []string, grants []oauth2.GrantType) error {
	if len(in) == 0 {
		return nil
	}
	for _, raw := range in {
		rt := oauth2.ResponseType(strings.TrimSpace(raw))
		if rt != oauth2.ResponseTypeCode {
			return oauth2.NewError(oauth2.ErrInvalidClientMetadata, "unsupported response_type")
		}
	}
	if !grantsHas(grants, oauth2.GrantAuthorizationCode) {
		return oauth2.NewError(oauth2.ErrInvalidClientMetadata, "response_types require authorization_code grant")
	}
	return nil
}

func grantsHas(grants []oauth2.GrantType, want oauth2.GrantType) bool {
	for _, g := range grants {
		if g == want {
			return true
		}
	}
	return false
}

func grantTypesToStrings(grants []oauth2.GrantType) []string {
	out := make([]string, 0, len(grants))
	for _, g := range grants {
		out = append(out, string(g))
	}
	return out
}

func effectiveAuthMethod(c *oauth2.Client) string {
	if c.TokenEndpointAuthMethod != "" {
		return c.TokenEndpointAuthMethod
	}
	if c.Type == oauth2.ClientPublic {
		return "none"
	}
	return "client_secret_basic"
}

func registrationClientURI(issuer, clientID string) string {
	base := strings.TrimRight(strings.TrimSpace(issuer), "/")
	if base == "" || clientID == "" {
		return ""
	}
	return base + "/register/" + url.PathEscape(clientID)
}

func (s *RegistrationService) tracer() telemetry.Tracer {
	if s.Instrument != nil {
		return s.Instrument.Tracer
	}
	return telemetry.NopTracer{}
}
