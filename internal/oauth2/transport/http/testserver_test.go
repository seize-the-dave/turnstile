package http_test

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http/httptest"
	"testing"

	"go-auth/internal/jwa"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/issuer"
	oauthhttp "go-auth/internal/oauth2/transport/http"
	"go-auth/internal/store/memory"
)

func newTestIssuerInstance(t *testing.T, issuerURL string, register func(*memory.ClientStore)) *issuer.Instance {
	t.Helper()
	clientStore := memory.NewClientStore()
	if register != nil {
		register(clientStore)
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks := jwa.NewKeySet()
	if err := ks.Add(jwa.Key{ID: "test-sig", Algorithm: "RS256", Private: priv}); err != nil {
		t.Fatal(err)
	}
	inst, err := issuer.NewInstance(issuer.BuildOptions{
		Issuer:      issuerURL,
		ClientStore: clientStore,
		Keys:        ks,
		Config:      oauth2.DefaultConfig(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return inst
}

func startTestServer(t *testing.T, inst *issuer.Instance, extraHosts ...string) *httptest.Server {
	t.Helper()
	return oauthhttp.StartTestServer(t, inst, extraHosts...)
}

func testRSAKeySet(t *testing.T) *jwa.KeySet {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks := jwa.NewKeySet()
	if err := ks.Add(jwa.Key{ID: "sig-1", Algorithm: "RS256", Private: priv}); err != nil {
		t.Fatal(err)
	}
	return ks
}