package http_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/issuer"
	"go-auth/internal/store/memory"
)

func TestCIBAPollGrantFlow(t *testing.T) {
	t.Parallel()
	srv := newCIBATestServer(t)

	form := url.Values{
		"client_id":  {"ciba-client"},
		"scope":      {"openid"},
		"login_hint": {"demo-user@example.com"},
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/bc_authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("ciba-client", "ciba-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bc_authorize %d %s", resp.StatusCode, body)
	}
	var auth map[string]any
	if err := json.Unmarshal(body, &auth); err != nil {
		t.Fatal(err)
	}
	authReqID, _ := auth["auth_req_id"].(string)
	if authReqID == "" {
		t.Fatalf("missing auth_req_id: %v", auth)
	}

	tokForm := url.Values{
		"grant_type":  {string(oauth2.GrantCIBA)},
		"auth_req_id": {authReqID},
	}
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(tokForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("ciba-client", "ciba-secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	pendingBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected pending 400, got %d %s", resp.StatusCode, pendingBody)
	}
	var pending map[string]any
	_ = json.Unmarshal(pendingBody, &pending)
	if pending["error"] != string(oauth2.ErrAuthorizationPending) {
		t.Fatalf("error %v", pending)
	}

	verifyForm := url.Values{"auth_req_id": {authReqID}}
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/ciba", strings.NewReader(verifyForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify status %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(tokForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("ciba-client", "ciba-secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	tokBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("token %d %s", resp.StatusCode, tokBody)
	}
	var tokens map[string]any
	if err := json.Unmarshal(tokBody, &tokens); err != nil {
		t.Fatal(err)
	}
	if tokens["access_token"] == nil || tokens["id_token"] == nil {
		t.Fatalf("expected access_token and id_token: %v", tokens)
	}
}

func TestCIBAMetadataAdvertisesBackchannelEndpoint(t *testing.T) {
	t.Parallel()
	srv := newCIBATestServer(t)
	resp, err := http.Get(srv.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	ep, _ := doc["backchannel_authentication_endpoint"].(string)
	if ep != "https://as.example.com/bc_authorize" {
		t.Fatalf("backchannel_authentication_endpoint %v", ep)
	}
	modes, _ := doc["backchannel_token_delivery_modes_supported"].([]any)
	if len(modes) == 0 || modes[0] != oauth2.CIBADeliveryPoll {
		t.Fatalf("delivery modes %v", modes)
	}
	grants, _ := doc["grant_types_supported"].([]any)
	found := false
	for _, g := range grants {
		if g == string(oauth2.GrantCIBA) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("grant_types_supported missing CIBA: %v", grants)
	}
}

func newCIBATestServer(t *testing.T) *httptest.Server {
	t.Helper()
	cfg := oauth2.DefaultConfig()
	cfg.CIBAPollInterval = time.Nanosecond
	clientStore := memory.NewClientStore()
	clientStore.Register(&oauth2.Client{
		ID:                           "ciba-client",
		Type:                         oauth2.ClientConfidential,
		SecretHash:                   oauth2.HashToken("ciba-secret"),
		GrantTypes:                   []oauth2.GrantType{oauth2.GrantCIBA},
		Scopes:                       oauth2.ParseScope("openid profile"),
		BackchannelTokenDeliveryMode: oauth2.CIBADeliveryPoll,
	})
	inst, err := issuer.NewInstance(issuer.BuildOptions{
		Issuer:      "https://as.example.com",
		ClientStore: clientStore,
		Keys:        testRSAKeySet(t),
		Config:      cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	return startTestServer(t, inst)
}
