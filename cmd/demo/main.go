// Command demo runs the Turnstile OAuth playground (web client + resource server).
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go-auth/internal/demo"
)

func main() {
	cfg := demo.DefaultConfig()
	flag.StringVar(&cfg.ListenAddr, "addr", cfg.ListenAddr, "HTTP listen address")
	flag.StringVar(&cfg.Issuer, "issuer", cfg.Issuer, "authorization server issuer URL")
	flag.StringVar(&cfg.ClientID, "client-id", cfg.ClientID, "OAuth client_id")
	flag.StringVar(&cfg.ClientSecret, "client-secret", cfg.ClientSecret, "OAuth client_secret")
	flag.StringVar(&cfg.RedirectURI, "redirect-uri", cfg.RedirectURI, "authorization code redirect URI")
	flag.StringVar(&cfg.PostLogoutRedirect, "post-logout-redirect-uri", cfg.PostLogoutRedirect, "RP logout redirect URI")
	flag.StringVar(&cfg.Resource, "resource", cfg.Resource, "RFC 8707 resource / JWT aud")
	flag.StringVar(&cfg.PublicBaseURL, "public-url", cfg.PublicBaseURL, "this demo's external base URL (for RS proxy calls)")
	flag.Parse()

	if err := cfg.Normalize(); err != nil {
		slog.Error("invalid config", "error", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srv, err := demo.NewServer(ctx, cfg, slog.Default())
	if err != nil {
		slog.Error("demo server setup failed", "error", err)
		os.Exit(1)
	}

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		slog.Info("demo playground listening", "addr", cfg.ListenAddr, "issuer", cfg.Issuer)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("listen failed", "error", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	_ = httpSrv.Shutdown(shutdownCtx)
}