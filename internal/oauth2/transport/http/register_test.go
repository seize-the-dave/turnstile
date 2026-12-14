package http_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/issuer"
	"go-auth/internal/store/memory"
)

func newRegistrationTestServer(t *testing.T, policy oauth2.RegistrationPolicy) (*httptest.Server, *memory.ClientStore) {
	t.Helper()
	clients := memory.NewClientStore()
	inst, err := issuer.NewInstance(issuer.BuildOptions{
		Issuer:             "https://as.example.com",
		ClientStore:        clients,
		Keys:               testRSAKeySet(t),
		Config:             oauth2.DefaultConfig(),
		RegistrationPolicy: policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	return startTestServer(t, inst), clients
}

func registerTestClient(t *testing.T, srv *httptest.Server) map[string]any {
	t.Helper()
	body := []byte(`{
		"redirect_uris": ["https://client.example/cb"],
		"grant_types": ["authorization_code"],
		"token_endpoint_auth_method": "client_secret_basic",
		"scope": "openid",
		"client_name": "Managed"
	}`)
	resp, err := http.Post(srv.URL+"/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status %d", resp.StatusCode)
	}
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestRegisterEndpointCreatesClient(t *testing.T) {
	t.Parallel()
	srv, clients := newRegistrationTestServer(t, oauth2.RegistrationPolicy{})
	defer srv.Close()

	body := []byte(`{
		"redirect_uris": ["https://client.example/cb"],
		"grant_types": ["authorization_code"],
		"token_endpoint_auth_method": "client_secret_basic",
		"scope": "openid",
		"client_name": "Example"
	}`)
	resp, err := http.Post(srv.URL+"/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	clientID, _ := doc["client_id"].(string)
	secret, _ := doc["client_secret"].(string)
	if clientID == "" || secret == "" {
		t.Fatalf("response %+v", doc)
	}
	stored, err := clients.GetClient(context.Background(), clientID)
	if err != nil {
		t.Fatal(err)
	}
	if !oauth2.SecretEqual(secret, stored.SecretHash) {
		t.Fatal("stored secret mismatch")
	}
}

func TestRegisterEndpointRequiresInitialAccessToken(t *testing.T) {
	t.Parallel()
	plain := "demo-iat"
	srv, _ := newRegistrationTestServer(t, oauth2.RegistrationPolicy{
		RequireInitialAccessToken: true,
		InitialAccessTokenHashes:  [][]byte{oauth2.HashToken(plain)},
	})
	defer srv.Close()

	body := []byte(`{"redirect_uris":["https://client.example/cb"],"scope":"openid"}`)
	resp, err := http.Post(srv.URL+"/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/register", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+plain)
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusCreated {
		t.Fatalf("status %d", resp2.StatusCode)
	}
}

func TestRegisterEndpointIgnoresUnknownMetadata(t *testing.T) {
	t.Parallel()
	srv, _ := newRegistrationTestServer(t, oauth2.RegistrationPolicy{})
	defer srv.Close()

	body := []byte(`{
		"redirect_uris": ["https://client.example/cb"],
		"scope": "openid",
		"custom_extension": true
	}`)
	resp, err := http.Post(srv.URL+"/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestWellKnownAdvertisesRegistrationEndpoint(t *testing.T) {
	t.Parallel()
	srv := startTestServer(t, newTestIssuerInstance(t, "https://as.example.com", nil))
	defer srv.Close()

	for _, path := range []string{
		"/.well-known/oauth-authorization-server",
		"/.well-known/openid-configuration",
	} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
			resp.Body.Close()
			t.Fatal(err)
		}
		resp.Body.Close()
		if doc["registration_endpoint"] != "https://as.example.com/register" {
			t.Fatalf("%s registration_endpoint %v", path, doc["registration_endpoint"])
		}
	}
}

func TestRegisterClientConfigurationCRUD(t *testing.T) {
	t.Parallel()
	srv, clients := newRegistrationTestServer(t, oauth2.RegistrationPolicy{})
	defer srv.Close()

	created := registerTestClient(t, srv)
	clientID, _ := created["client_id"].(string)
	regToken, _ := created["registration_access_token"].(string)
	secret, _ := created["client_secret"].(string)

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/register/"+clientID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+regToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status %d", resp.StatusCode)
	}
	var readDoc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&readDoc); err != nil {
		t.Fatal(err)
	}
	newRegToken, _ := readDoc["registration_access_token"].(string)
	if newRegToken == "" || newRegToken == regToken {
		t.Fatal("expected rotated registration access token on GET")
	}

	updateBody := map[string]any{
		"client_id":                  clientID,
		"client_secret":              secret,
		"redirect_uris":              []string{"https://client.example/cb2"},
		"grant_types":                []string{"authorization_code"},
		"token_endpoint_auth_method": "client_secret_basic",
		"scope":                      "openid profile",
		"client_name":                "Updated",
	}
	raw, _ := json.Marshal(updateBody)
	putReq, err := http.NewRequest(http.MethodPut, srv.URL+"/register/"+clientID, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	putReq.Header.Set("Content-Type", "application/json")
	putReq.Header.Set("Authorization", "Bearer "+newRegToken)
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	defer putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT status %d", putResp.StatusCode)
	}
	var putDoc map[string]any
	if err := json.NewDecoder(putResp.Body).Decode(&putDoc); err != nil {
		t.Fatal(err)
	}
	putRegToken, _ := putDoc["registration_access_token"].(string)
	if putDoc["client_name"] != "Updated" {
		t.Fatalf("client_name %v", putDoc["client_name"])
	}

	delReq, err := http.NewRequest(http.MethodDelete, srv.URL+"/register/"+clientID, nil)
	if err != nil {
		t.Fatal(err)
	}
	delReq.Header.Set("Authorization", "Bearer "+putRegToken)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	defer delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status %d", delResp.StatusCode)
	}
	if _, err := clients.GetClient(context.Background(), clientID); err == nil {
		t.Fatal("expected client deleted")
	}
}

func TestRegisterClientConfigurationUnauthorized(t *testing.T) {
	t.Parallel()
	srv, _ := newRegistrationTestServer(t, oauth2.RegistrationPolicy{})
	defer srv.Close()
	created := registerTestClient(t, srv)
	clientID, _ := created["client_id"].(string)

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/register/"+clientID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer wrong")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") == "" {
		t.Fatal("expected WWW-Authenticate")
	}
}
