// Package issuer constructs and routes isolated OAuth 2.0 / OpenID Connect
// authorization server instances keyed by HTTP Host header for multi-issuer
// deployments (see ARCHITECTURE.md).
//
// Specifications implemented and referenced:
//   - RFC 6749: The OAuth 2.0 Authorization Framework
//     (https://www.rfc-editor.org/rfc/rfc6749)
//   - RFC 7591 / RFC 7592: Dynamic Client Registration and Management
//     (https://www.rfc-editor.org/rfc/rfc7591, https://www.rfc-editor.org/rfc/rfc7592)
//   - RFC 8414: OAuth 2.0 Authorization Server Metadata
//     (https://www.rfc-editor.org/rfc/rfc8414)
//   - RFC 9068: JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens
//     (https://www.rfc-editor.org/rfc/rfc9068)
//   - RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP)
//     (https://www.rfc-editor.org/rfc/rfc9449)
//   - RFC 9728: OAuth 2.0 Protected Resource Metadata
//     (https://www.rfc-editor.org/rfc/rfc9728)
package issuer

import (
	"fmt"
	"strings"

	"go-auth/internal/jwa"
	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
	"go-auth/internal/telemetry"
)

// Instance holds one isolated authorization server tenant with its own
// canonical issuer identifier (RFC 8414 section 2,
// https://www.rfc-editor.org/rfc/rfc8414#section-2), signing key set, stores,
// and protocol services (see ARCHITECTURE.md).
//
// Invariants:
//   - All services on an Instance share the same Issuer, ClientStore, Keys,
//     and underlying token/code/session stores, isolating tenants from one
//     another.
//   - ProtectedResources and ProtectedResourceMetadata are defensively copied
//     at construction time.
//
// Concurrency: an Instance is immutable after construction by NewInstance and
// is safe for concurrent use by multiple goroutines, provided the configured
// ClientStore, Keys, and ResourceOwnerAuthenticator are concurrency-safe.
type Instance struct {
	// Issuer is the authorization server's canonical issuer identifier URL
	// (RFC 8414 section 2, https://www.rfc-editor.org/rfc/rfc8414#section-2).
	Issuer string
	// Authorize serves the authorization endpoint (RFC 6749 section 3.1).
	Authorize *service.AuthorizeService
	// Token serves the token, introspection, revocation, and UserInfo operations
	// (RFC 6749 section 3.2, RFC 7009, RFC 7662, OpenID Connect Core 1.0 section 5.3).
	Token *service.TokenService
	// Device serves the RFC 8628 device authorization grant endpoints.
	Device *service.DeviceService
	// CIBA serves OpenID Connect CIBA backchannel authentication requests.
	CIBA *service.CIBAService
	// PAR serves the RFC 9126 pushed authorization request endpoint.
	PAR *service.PARService
	// Registration serves RFC 7591 registration and RFC 7592 client management.
	Registration *service.RegistrationService
	// Logout serves OpenID Connect RP-Initiated and Front-Channel Logout.
	Logout *service.LogoutService
	// Keys holds the issuer's asymmetric/symmetric JWS signing keys published at
	// jwks_uri (RFC 7517, RFC 8414 section 2).
	Keys *jwa.KeySet
	// ProtectedResources lists protected resource identifiers associated with
	// this issuer (RFC 9728, https://www.rfc-editor.org/rfc/rfc9728).
	ProtectedResources []string
	// ProtectedResourceMetadata holds RFC 9728 protected resource metadata
	// documents served for this issuer (https://www.rfc-editor.org/rfc/rfc9728#section-2).
	ProtectedResourceMetadata []oauth2.ProtectedResourceMetadata
	// DPoPReplay tracks seen DPoP proof jti values to prevent proof replay
	// (RFC 9449 section 11.1, https://www.rfc-editor.org/rfc/rfc9449#section-11.1).
	DPoPReplay oauth2.DPoPReplayStore
}

// BuildOptions specifies validated inputs for constructing a single issuer
// Instance via NewInstance (see ARCHITECTURE.md).
type BuildOptions struct {
	// Issuer is the required canonical issuer identifier URL (RFC 8414 section 2,
	// https://www.rfc-editor.org/rfc/rfc8414#section-2).
	Issuer string
	// ClientStore is the required store of registered OAuth 2.0 clients.
	ClientStore oauth2.ClientStore
	// Keys is the required signing key set for JWT access tokens, ID Tokens,
	// and JWKS publication (RFC 7517, RFC 9068).
	Keys *jwa.KeySet
	// Config specifies token lifetimes and protocol flags. When
	// AuthorizationCodeTTL is zero, oauth2.DefaultConfig() is used.
	Config oauth2.ServerConfig
	// RegistrationPolicy controls RFC 7591 open vs initial-access-token
	// dynamic client registration (https://www.rfc-editor.org/rfc/rfc7591#section-3.1.1).
	RegistrationPolicy oauth2.RegistrationPolicy
	// ProtectedResources lists RFC 8707 / RFC 9728 resource identifiers.
	ProtectedResources []string
	// ProtectedResourceMetadata holds RFC 9728 metadata documents for this issuer.
	ProtectedResourceMetadata []oauth2.ProtectedResourceMetadata
	// Instrument optionally attaches OpenTelemetry tracing and metrics.
	Instrument *telemetry.Instrumentation
	// Auth authenticates resource owners during interactive, device, and CIBA
	// flows. When nil, a demo memory.FixedAuthenticator is used.
	Auth oauth2.ResourceOwnerAuthenticator
}

// NewInstance constructs an isolated Instance with dedicated in-memory stores
// and wired OAuth 2.0 / OIDC services for a single issuer (see ARCHITECTURE.md).
//
// It returns an error if opts.Issuer is empty, opts.ClientStore is nil, or
// opts.Keys is nil. JWT access token verification is configured to enforce
// ExpectedIssuer, RequireExpiration, and RejectUnsecured per RFC 8725
// (https://www.rfc-editor.org/rfc/rfc8725#section-3).
func NewInstance(opts BuildOptions) (*Instance, error) {
	if strings.TrimSpace(opts.Issuer) == "" {
		return nil, fmt.Errorf("issuer is required")
	}
	if opts.ClientStore == nil {
		return nil, fmt.Errorf("client store is required")
	}
	if opts.Keys == nil {
		return nil, fmt.Errorf("keys are required")
	}
	if opts.Auth == nil {
		opts.Auth = memory.FixedAuthenticator{Owner: "demo-user"}
	}
	cfg := opts.Config
	if cfg.AuthorizationCodeTTL == 0 {
		cfg = oauth2.DefaultConfig()
	}

	codeStore := memory.NewCodeStore()
	deviceStore := memory.NewDeviceStore()
	cibaStore := memory.NewCIBAStore()
	tokenStore := memory.NewTokenStore()
	parStore := memory.NewPARStore()
	sessionStore := memory.NewSessionStore()
	gen := oauth2.DefaultTokenGenerator{}
	clock := oauth2.RealClock{}

	authorizeSvc := &service.AuthorizeService{
		Clients:    opts.ClientStore,
		Codes:      codeStore,
		PAR:        parStore,
		Sessions:   sessionStore,
		Tokens:     gen,
		Auth:       opts.Auth,
		Clock:      clock,
		Config:     cfg,
		Instrument: opts.Instrument,
		Issuer:     opts.Issuer,
	}
	parSvc := &service.PARService{
		Clients:    opts.ClientStore,
		PAR:        parStore,
		Clock:      clock,
		Config:     cfg,
		Instrument: opts.Instrument,
		Issuer:     opts.Issuer,
	}
	assertions := oauth2.NewDefaultAssertionRegistry(opts.ClientStore, nil)
	tokenSvc := &service.TokenService{
		Clients:    opts.ClientStore,
		Codes:      codeStore,
		Devices:    deviceStore,
		CIBA:       cibaStore,
		Tokens:     tokenStore,
		Generator:  gen,
		Clock:      clock,
		Config:     cfg,
		Instrument: opts.Instrument,
		Issuer:     opts.Issuer,
		AccessJWT:  oauth2.KeySetAccessTokenSigner{Keys: opts.Keys},
		JWTAccess: &oauth2.KeySetJWTVerifier{
			Keys: opts.Keys,
			Validate: jwt.ValidateOptions{
				ExpectedIssuer:    opts.Issuer,
				RequireExpiration: true,
				RejectUnsecured:   true,
			},
		},
		Assertions: assertions,
		IDTokens:   oauth2.KeySetIDTokenSigner{Keys: opts.Keys},
		Sessions:   sessionStore,
	}
	deviceSvc := &service.DeviceService{
		Clients:    opts.ClientStore,
		Devices:    deviceStore,
		Generator:  gen,
		Auth:       opts.Auth,
		Clock:      clock,
		Config:     cfg,
		Issuer:     opts.Issuer,
		Instrument: opts.Instrument,
	}
	cibaSvc := &service.CIBAService{
		Clients:    opts.ClientStore,
		CIBA:       cibaStore,
		Generator:  gen,
		Auth:       opts.Auth,
		Assertions: assertions,
		Clock:      clock,
		Config:     cfg,
		Issuer:     opts.Issuer,
		Instrument: opts.Instrument,
	}
	registrationSvc := &service.RegistrationService{
		Clients:    opts.ClientStore,
		Tokens:     tokenStore,
		Clock:      clock,
		Issuer:     opts.Issuer,
		Policy:     opts.RegistrationPolicy,
		Instrument: opts.Instrument,
	}
	logoutSvc := &service.LogoutService{
		Clients:           opts.ClientStore,
		Tokens:            tokenStore,
		Sessions:          sessionStore,
		Keys:              opts.Keys,
		Issuer:            opts.Issuer,
		BackChannelSender: &oauth2.HTTPBackChannelLogoutSender{},
		Clock:             clock,
		Instrument:        opts.Instrument,
	}

	return &Instance{
		Issuer:                    opts.Issuer,
		Authorize:                 authorizeSvc,
		Token:                     tokenSvc,
		Device:                    deviceSvc,
		CIBA:                      cibaSvc,
		PAR:                       parSvc,
		Registration:              registrationSvc,
		Logout:                    logoutSvc,
		Keys:                      opts.Keys,
		ProtectedResources:        append([]string(nil), opts.ProtectedResources...),
		ProtectedResourceMetadata: append([]oauth2.ProtectedResourceMetadata(nil), opts.ProtectedResourceMetadata...),
		DPoPReplay:                oauth2.NewMemoryDPoPReplayStore(),
	}, nil
}
