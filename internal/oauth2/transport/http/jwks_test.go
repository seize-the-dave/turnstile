package http_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"go-auth/internal/jwa"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/issuer"
	"go-auth/internal/store/memory"
)

func TestWellKnownJWKS(t *testing.T) {
	t.Parallel()
	ks := jwa.NewKeySet()
	priv, err := jwa.GenerateRSAKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Add(jwa.Key{ID: "sig-1", Algorithm: "RS256", Private: priv}); err != nil {
		t.Fatal(err)
	}
	inst, err := issuer.NewInstance(issuer.BuildOptions{
		Issuer:      "https://as.example.com",
		ClientStore: memory.NewClientStore(),
		Keys:        ks,
		Config:      oauth2.DefaultConfig(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := startTestServer(t, inst)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Keys) != 1 {
		t.Fatalf("keys=%d", len(doc.Keys))
	}
	k := doc.Keys[0]
	if k["kid"] != "sig-1" || k["kty"] != "RSA" || k["alg"] != "RS256" {
		t.Fatalf("key=%v", k)
	}
	if _, ok := k["d"]; ok {
		t.Fatal("private exponent must not be published")
	}

	metaResp, err := http.Get(srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer metaResp.Body.Close()
	var meta map[string]any
	if err := json.NewDecoder(metaResp.Body).Decode(&meta); err != nil {
		t.Fatal(err)
	}
	if meta["jwks_uri"] != "https://as.example.com/.well-known/jwks.json" {
		t.Fatalf("jwks_uri=%v", meta["jwks_uri"])
	}
}