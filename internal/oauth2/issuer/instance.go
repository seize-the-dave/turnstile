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

// Instance is one isolated authorization server (clients, keys, stores, services).
type Instance struct {
	Issuer                    string
	Authorize                 *service.AuthorizeService
	Token                     *service.TokenService
	Device                    *service.DeviceService
	CIBA                      *service.CIBAService
	PAR                       *service.PARService
	Registration              *service.RegistrationService
	Logout                    *service.LogoutService
	Keys                      *jwa.KeySet
	ProtectedResources        []string
	ProtectedResourceMetadata []oauth2.ProtectedResourceMetadata
	DPoPReplay                oauth2.DPoPReplayStore
}

// BuildOptions wires one issuer instance from already-validated configuration inputs.
type BuildOptions struct {
	Issuer                         string
	ClientStore                    oauth2.ClientStore
	Keys                           *jwa.KeySet
	Config                         oauth2.ServerConfig
	RegistrationPolicy             oauth2.RegistrationPolicy
	ProtectedResources             []string
	ProtectedResourceMetadata      []oauth2.ProtectedResourceMetadata
	Instrument                     *telemetry.Instrumentation
	Auth                           oauth2.ResourceOwnerAuthenticator
}

// NewInstance constructs services and stores for a single issuer.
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
		Clients:    opts.ClientStore,
		Tokens:     tokenStore,
		Sessions:   sessionStore,
		Keys:       opts.Keys,
		Issuer:     opts.Issuer,
		Instrument: opts.Instrument,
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