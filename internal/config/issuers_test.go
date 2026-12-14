package config_test

import (
	"path/filepath"
	"testing"

	"go-auth/internal/config"
	"go-auth/internal/oauth2/issuer"
)

func TestLoadIssuersExample(t *testing.T) {
	t.Parallel()
	path := filepath.Join("..", "..", "configs", "issuers.example.json")
	loaded, err := config.LoadIssuers(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 {
		t.Fatalf("issuers %d", len(loaded))
	}
	if _, err := issuer.LoadRegistry(loaded, nil); err != nil {
		t.Fatal(err)
	}
}

func TestLegacySingleIssuer(t *testing.T) {
	t.Parallel()
	path := filepath.Join("..", "..", "configs")
	loaded, err := config.LegacySingleIssuer(
		"http://127.0.0.1:8080",
		filepath.Join(path, "clients.example.json"),
		filepath.Join(path, "keys.example.json"),
		true,
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Hosts) < 1 {
		t.Fatal("expected hosts")
	}
	if _, err := issuer.LoadRegistry([]config.LoadedIssuer{loaded}, nil); err != nil {
		t.Fatal(err)
	}
}