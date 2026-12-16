// Command authserver runs the Turnstile OAuth 2.0 and OpenID Connect
// authorization server.
//
// It loads either a multi-issuer configuration (-issuers-file /
// GO_AUTH_ISSUERS_FILE) or a legacy single-issuer shorthand (-issuer,
// -clients-file, -keys-file), wires OpenTelemetry tracing/metrics via
// [telemetry.Setup], and serves the HTTP transport layer from
// [oauthhttp.Server] with graceful SIGINT/SIGTERM shutdown.
//
// Standards and deployment guidance:
//   - RFC 6749: The OAuth 2.0 Authorization Framework
//     (https://www.rfc-editor.org/rfc/rfc6749)
//   - RFC 7591: OAuth 2.0 Dynamic Client Registration Protocol
//     (https://www.rfc-editor.org/rfc/rfc7591) — controlled by
//     -registration-open and -registration-initial-access-token
//   - RFC 9700: OAuth 2.0 Security Best Current Practice
//     (https://www.rfc-editor.org/rfc/rfc9700) — terminate TLS at the edge
//   - See ARCHITECTURE.md for the full RFC mapping and multi-issuer setup.
package main

import (
	"context"
	"flag"
	"log/slog"
	nethttp "net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go-auth/internal/config"
	issuerpkg "go-auth/internal/oauth2/issuer"
	oauthhttp "go-auth/internal/oauth2/transport/http"
	"go-auth/internal/telemetry"
)

const (
	defaultClientsFile = "configs/clients.example.json"
	defaultKeysFile    = "configs/keys.example.json"
)

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	issuersFile := flag.String("issuers-file", envOr("", "GO_AUTH_ISSUERS_FILE"), "path to JSON multi-issuer config")
	issuerFlag := flag.String("issuer", "http://localhost:8080", "authorization server issuer URL (single-issuer shorthand)")
	clientsFile := flag.String("clients-file", envOr(defaultClientsFile, "GO_AUTH_CLIENTS_FILE"), "clients file when -issuers-file is unset")
	keysFile := flag.String("keys-file", envOr(defaultKeysFile, "GO_AUTH_KEYS_FILE"), "keys file when -issuers-file is unset")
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

	var loaded []config.LoadedIssuer
	if strings.TrimSpace(*issuersFile) != "" {
		loaded, err = config.LoadIssuers(*issuersFile)
		if err != nil {
			logger.Error("load issuers", "file", *issuersFile, "error", err)
			os.Exit(1)
		}
		logger.Info("loaded issuer configuration", "file", *issuersFile, "count", len(loaded))
	} else {
		legacy, lerr := config.LegacySingleIssuer(*issuerFlag, *clientsFile, *keysFile, *registrationOpen, *registrationIAT)
		if lerr != nil {
			logger.Error("load legacy issuer configuration", "error", lerr)
			os.Exit(1)
		}
		loaded = []config.LoadedIssuer{legacy}
		logger.Info("loaded legacy single-issuer configuration", "issuer", legacy.Issuer)
	}

	registry, err := issuerpkg.LoadRegistry(loaded, inst)
	if err != nil {
		logger.Error("build issuer registry", "error", err)
		os.Exit(1)
	}

	srv := &oauthhttp.Server{
		Registry: registry,
		Logger:   logger,
		Inst:     inst,
	}

	oauthhttp.LogHTTPSWarning(ctx, logger, false)
	httpServer := &nethttp.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}

	go func() {
		logger.Info("authorization server listening", "addr", *addr)
		if err := httpServer.ListenAndServe(); err != nil && err != nethttp.ErrServerClosed {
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
