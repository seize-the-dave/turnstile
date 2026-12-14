package http_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go-auth/internal/jwa"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/issuer"
	oauthhttp "go-auth/internal/oauth2/transport/http"
	"go-auth/internal/store/memory"
)

func TestMultiIssuerIsolationByHost(t *testing.T) {
	t.Parallel()

	secretA := "secret-a"
	instA := newNamedIssuerInstance(t, "https://as-a.example.com", "client-a", secretA, "kid-a")
	secretB := "secret-b"
	instB := newNamedIssuerInstance(t, "https://as-b.example.com", "client-b", secretB, "kid-b")

	srv := startMultiHostServer(t, map[string]*issuer.Instance{
		"as-a.example.com": instA,
		"as-b.example.com": instB,
	})
	defer srv.Close()

	tokA := clientCredentialsToken(t, srv.URL, "as-a.example.com", "client-a", secretA)
	tokB := clientCredentialsToken(t, srv.URL, "as-b.example.com", "client-b", secretB)

	var claimsA, claimsB map[string]any
	decodeJWTPayload(t, tokA, &claimsA)
	decodeJWTPayload(t, tokB, &claimsB)
	if claimsA["iss"] != "https://as-a.example.com" {
		t.Fatalf("iss A %v", claimsA["iss"])
	}
	if claimsB["iss"] != "https://as-b.example.com" {
		t.Fatalf("iss B %v", claimsB["iss"])
	}

	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(form.Encode()))
	req.Host = "as-b.example.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("client-a", secretA)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected invalid_client on wrong issuer, status %d body %s", resp.StatusCode, body)
	}
}

func startMultiHostServer(t *testing.T, hosts map[string]*issuer.Instance) *httptest.Server {
	t.Helper()
	reg := issuer.NewEmptyRegistry()
	for host, inst := range hosts {
		if err := reg.RegisterHost(host, inst); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewUnstartedServer((&oauthhttp.Server{Registry: reg}).Handler())
	if err := reg.RegisterHost(srv.Listener.Addr().String(), firstInstance(hosts)); err != nil {
		t.Fatal(err)
	}
	srv.Start()
	return srv
}

func firstInstance(hosts map[string]*issuer.Instance) *issuer.Instance {
	for _, inst := range hosts {
		return inst
	}
	return nil
}

func clientCredentialsToken(t *testing.T, baseURL, host, clientID, secret string) string {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}}
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/token", strings.NewReader(form.Encode()))
	req.Host = host
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("token status %d %s", resp.StatusCode, body)
	}
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	tok, _ := doc["access_token"].(string)
	if tok == "" {
		t.Fatal("missing access_token")
	}
	return tok
}

func decodeJWTPayload(t *testing.T, compact string, out *map[string]any) {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt parts %d", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatal(err)
	}
}

func newNamedIssuerInstance(t *testing.T, issuerURL, clientID, secret, kid string) *issuer.Instance {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks := jwa.NewKeySet()
	if err := ks.Add(jwa.Key{ID: kid, Algorithm: "RS256", Private: priv}); err != nil {
		t.Fatal(err)
	}
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:                clientID,
		SecretHash:        oauth2.HashToken(secret),
		Type:              oauth2.ClientConfidential,
		RedirectURIs:      []string{"https://client.example/cb"},
		GrantTypes:        []oauth2.GrantType{oauth2.GrantClientCredentials},
		Scopes:            oauth2.ParseScope("openid"),
		AccessTokenFormat: oauth2.AccessTokenFormatJWT,
	})
	inst, err := issuer.NewInstance(issuer.BuildOptions{
		Issuer:      issuerURL,
		ClientStore: clients,
		Keys:        ks,
		Config:      oauth2.DefaultConfig(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return inst
}