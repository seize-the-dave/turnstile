// Command authserver runs an RFC 6749 OAuth 2.0 authorization server demo.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go-auth/internal/config"
	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	oauthhttp "go-auth/internal/oauth2/transport/http"
	"go-auth/internal/store/memory"
	"go-auth/internal/telemetry"
)

const (
	defaultClientsFile = "configs/clients.example.json"
	defaultKeysFile    = "configs/keys.example.json"
)

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	issuer := flag.String("issuer", "http://localhost:8080", "authorization server issuer URL (RFC 8414)")
	clientsFile := flag.String("clients-file", envOr(defaultClientsFile, "GO_AUTH_CLIENTS_FILE"), "path to JSON OAuth clients config")
	keysFile := flag.String("keys-file", envOr(defaultKeysFile, "GO_AUTH_KEYS_FILE"), "path to JSON signing keys config (JWKS)")
	registrationOpen := flag.Bool("registration-open", envOrBool(true, "GO_AUTH_REGISTRATION_OPEN"), "allow RFC 7591 open registration without an initial access token")
	registrationIAT := flag.String("registration-initial-access-token", envOr("", "GO_AUTH_REGISTRATION_INITIAL_ACCESS_TOKEN"), "optional initial access token for POST /register (hashed in memory)")
	flag.Parse()

	ctx := context.Background()
	inst, shutdown, err := telemetry.Setup(ctx, "go-auth")
	if err != nil {
		slog.Error("telemetry setup failed", "error", err)
		os.Exit(1)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdown(ctx)
	}()

	logger := slog.New(telemetry.TraceHandler(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	slog.SetDefault(logger)

	clientStore, err := config.LoadClientStore(*clientsFile)
	if err != nil {
		logger.Error("load clients", "file", *clientsFile, "error", err)
		os.Exit(1)
	}
	logger.Info("loaded oauth clients", "file", *clientsFile)

	keySet, err := config.LoadKeySet(*keysFile)
	if err != nil {
		logger.Error("load keys", "file", *keysFile, "error", err)
		os.Exit(1)
	}
	logger.Info("loaded signing keys", "file", *keysFile)

	codeStore := memory.NewCodeStore()
	deviceStore := memory.NewDeviceStore()
	cibaStore := memory.NewCIBAStore()
	tokenStore := memory.NewTokenStore()
	parStore := memory.NewPARStore()

	cfg := oauth2.DefaultConfig()
	gen := oauth2.DefaultTokenGenerator{}
	clock := oauth2.RealClock{}

	authorizeSvc := &service.AuthorizeService{
		Clients:    clientStore,
		Codes:      codeStore,
		PAR:        parStore,
		Tokens:     gen,
		Auth:       memory.FixedAuthenticator{Owner: "demo-user"},
		Clock:      clock,
		Config:     cfg,
		Instrument: inst,
		Issuer:     *issuer,
	}
	parSvc := &service.PARService{
		Clients:    clientStore,
		PAR:        parStore,
		Clock:      clock,
		Config:     cfg,
		Instrument: inst,
		Issuer:     *issuer,
	}
	dpopReplay := oauth2.NewMemoryDPoPReplayStore()
	assertions := oauth2.NewDefaultAssertionRegistry(clientStore, nil)
	tokenSvc := &service.TokenService{
		Clients:    clientStore,
		Codes:      codeStore,
		Devices:    deviceStore,
		CIBA:       cibaStore,
		Tokens:     tokenStore,
		Generator:  gen,
		Clock:      clock,
		Config:     cfg,
		Instrument: inst,
		Issuer:     *issuer,
		AccessJWT:  oauth2.KeySetAccessTokenSigner{Keys: keySet},
		JWTAccess: &oauth2.KeySetJWTVerifier{
			Keys: keySet,
			Validate: jwt.ValidateOptions{
				ExpectedIssuer:    *issuer,
				RequireExpiration: true,
				RejectUnsecured:   true,
			},
		},
		Assertions: assertions,
		IDTokens:   oauth2.KeySetIDTokenSigner{Keys: keySet},
	}
	deviceSvc := &service.DeviceService{
		Clients:    clientStore,
		Devices:    deviceStore,
		Generator:  gen,
		Auth:       memory.FixedAuthenticator{Owner: "demo-user"},
		Clock:      clock,
		Config:     cfg,
		Issuer:     *issuer,
		Instrument: inst,
	}
	cibaSvc := &service.CIBAService{
		Clients:    clientStore,
		CIBA:       cibaStore,
		Generator:  gen,
		Auth:       memory.FixedAuthenticator{Owner: "demo-user"},
		Assertions: assertions,
		Clock:      clock,
		Config:     cfg,
		Issuer:     *issuer,
		Instrument: inst,
	}
	regPolicy := oauth2.RegistrationPolicy{RequireInitialAccessToken: !*registrationOpen}
	if tok := strings.TrimSpace(*registrationIAT); tok != "" {
		regPolicy.InitialAccessTokenHashes = [][]byte{oauth2.HashToken(tok)}
		if !*registrationOpen {
			regPolicy.RequireInitialAccessToken = true
		}
	}
	if regPolicy.RequireInitialAccessToken && len(regPolicy.InitialAccessTokenHashes) == 0 {
		logger.Error("registration requires an initial access token; set -registration-initial-access-token or -registration-open=true")
		os.Exit(1)
	}
	registrationSvc := &service.RegistrationService{
		Clients:    clientStore,
		Tokens:     tokenStore,
		Clock:      clock,
		Issuer:     *issuer,
		Policy:     regPolicy,
		Instrument: inst,
	}

	normalizedIssuer, err := oauth2.NormalizeIssuer(*issuer)
	if err != nil {
		logger.Error("issuer", "error", err)
		os.Exit(1)
	}
	demoResource, err := oauth2.BuildProtectedResourceMetadata(oauth2.ProtectedResourceMetadataOptions{
		Resource:             normalizedIssuer,
		AuthorizationServers: []string{normalizedIssuer},
		ScopesSupported:      []string{oauth2.ScopeOpenID, "profile", "email"},
		ResourceName:         "Turnstile demo API",
		WithDefaults:         true,
	})
	if err != nil {
		logger.Error("protected resource metadata", "error", err)
		os.Exit(1)
	}

	srv := &oauthhttp.Server{
		Authorize:    authorizeSvc,
		Token:        tokenSvc,
		Device:       deviceSvc,
		CIBA:         cibaSvc,
		PAR:          parSvc,
		Registration: registrationSvc,
		Keys:         keySet,
		Issuer:       *issuer,
		ProtectedResources: []string{
			normalizedIssuer,
			"https://api.example.com",
		},
		ProtectedResourceMetadata: []oauth2.ProtectedResourceMetadata{demoResource},
		DPoPReplay:                dpopReplay,
		Logger:                    logger,
		Inst:                      inst,
	}

	oauthhttp.LogHTTPSWarning(ctx, logger, false)
	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}

	go func() {
		logger.Info("authorization server listening", "addr", *addr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("server failed", "error", err)
			os.Exit(1)
		}
	}()

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
}

func envOr(defaultVal, key string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

func envOrBool(defaultVal bool, key string) bool {
	v := os.Getenv(key)
	if v == "" {
		return defaultVal
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return defaultVal
	}
	return b
}
