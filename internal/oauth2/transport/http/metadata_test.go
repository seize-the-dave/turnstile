package http_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/issuer"
	"go-auth/internal/store/memory"
)

func TestWellKnownOAuthAuthorizationServer(t *testing.T) {
	t.Parallel()
	inst := newTestIssuerInstance(t, "https://as.example.com", nil)
	srv := startTestServer(t, inst)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type %q", ct)
	}
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc["issuer"] != "https://as.example.com" {
		t.Fatalf("issuer %v", doc["issuer"])
	}
	if doc["token_endpoint"] != "https://as.example.com/token" {
		t.Fatalf("token_endpoint %v", doc["token_endpoint"])
	}
	if doc["revocation_endpoint"] != "https://as.example.com/revoke" {
		t.Fatalf("revocation_endpoint %v", doc["revocation_endpoint"])
	}
	if doc["introspection_endpoint"] != "https://as.example.com/introspect" {
		t.Fatalf("introspection_endpoint %v", doc["introspection_endpoint"])
	}
	if doc["jwks_uri"] != "https://as.example.com/.well-known/jwks.json" {
		t.Fatalf("jwks_uri %v", doc["jwks_uri"])
	}
	if doc["authorization_response_iss_parameter_supported"] != true {
		t.Fatalf("authorization_response_iss_parameter_supported %v", doc["authorization_response_iss_parameter_supported"])
	}
}

func TestWellKnownOAuthProtectedResource(t *testing.T) {
	t.Parallel()
	resourceMeta, err := oauth2.BuildProtectedResourceMetadata(oauth2.ProtectedResourceMetadataOptions{
		Resource:               "https://as.example.com",
		AuthorizationServers:   []string{"https://as.example.com"},
		ScopesSupported:        []string{"profile"},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "Demo RS",
	})
	if err != nil {
		t.Fatal(err)
	}
	pathMeta, err := oauth2.BuildProtectedResourceMetadata(oauth2.ProtectedResourceMetadataOptions{
		Resource:               "https://as.example.com/api",
		AuthorizationServers:   []string{"https://as.example.com"},
		ScopesSupported:        []string{"api.read"},
		BearerMethodsSupported: []string{"header"},
	})
	if err != nil {
		t.Fatal(err)
	}
	inst, err := issuer.NewInstance(issuer.BuildOptions{
		Issuer:      "https://as.example.com",
		ClientStore: memory.NewClientStore(),
		Keys:        testRSAKeySet(t),
		Config:      oauth2.DefaultConfig(),
		ProtectedResources: []string{
			"https://as.example.com",
			"https://api.example.com",
		},
		ProtectedResourceMetadata: []oauth2.ProtectedResourceMetadata{resourceMeta, pathMeta},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := startTestServer(t, inst, "as.example.com")
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/.well-known/oauth-protected-resource", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "as.example.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc["resource"] != "https://as.example.com" {
		t.Fatalf("resource %v", doc["resource"])
	}
	methods, _ := doc["bearer_methods_supported"].([]any)
	if len(methods) != 1 || methods[0] != "header" {
		t.Fatalf("bearer_methods_supported %v", doc["bearer_methods_supported"])
	}

	req, err = http.NewRequest(http.MethodGet, srv.URL+"/.well-known/oauth-protected-resource/api", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "as.example.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("path status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc["resource"] != "https://as.example.com/api" {
		t.Fatalf("path resource %v", doc["resource"])
	}

	metaResp, err := http.Get(srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer metaResp.Body.Close()
	var asDoc map[string]any
	if err := json.NewDecoder(metaResp.Body).Decode(&asDoc); err != nil {
		t.Fatal(err)
	}
	resources, ok := asDoc["protected_resources"].([]any)
	if !ok || len(resources) < 2 {
		t.Fatalf("protected_resources %v", asDoc["protected_resources"])
	}
}

func TestWellKnownOpenIDConfiguration(t *testing.T) {
	t.Parallel()
	inst := newTestIssuerInstance(t, "https://op.example.com", nil)
	srv := startTestServer(t, inst)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type %q", ct)
	}
	if ao := resp.Header.Get("Access-Control-Allow-Origin"); ao != "*" {
		t.Fatalf("CORS %q", ao)
	}
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc["issuer"] != "https://op.example.com" {
		t.Fatalf("issuer %v", doc["issuer"])
	}
	required := []string{
		"authorization_endpoint",
		"token_endpoint",
		"userinfo_endpoint",
		"end_session_endpoint",
		"frontchannel_logout_supported",
		"frontchannel_logout_session_supported",
		"jwks_uri",
		"response_types_supported",
		"subject_types_supported",
		"id_token_signing_alg_values_supported",
		"scopes_supported",
		"claims_supported",
		"grant_types_supported",
		"revocation_endpoint",
		"introspection_endpoint",
	}
	for _, k := range required {
		if doc[k] == nil {
			t.Fatalf("missing %s in %v", k, doc)
		}
	}
	if doc["userinfo_endpoint"] != "https://op.example.com/userinfo" {
		t.Fatalf("userinfo_endpoint %v", doc["userinfo_endpoint"])
	}
	if doc["end_session_endpoint"] != "https://op.example.com/logout" {
		t.Fatalf("end_session_endpoint %v", doc["end_session_endpoint"])
	}
	if doc["jwks_uri"] != "https://op.example.com/.well-known/jwks.json" {
		t.Fatalf("jwks_uri %v", doc["jwks_uri"])
	}
	if doc["request_parameter_supported"] != true || doc["request_uri_parameter_supported"] != true {
		t.Fatalf("request flags %v %v", doc["request_parameter_supported"], doc["request_uri_parameter_supported"])
	}
}

func TestUnknownHostReturnsNotFound(t *testing.T) {
	t.Parallel()
	inst := newTestIssuerInstance(t, "https://as.example.com", nil)
	srv := startTestServer(t, inst)
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/.well-known/oauth-authorization-server", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "unknown.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
}