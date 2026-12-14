package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-auth/internal/demo/api"
	"go-auth/pkg/oauth2/bearer"
)

func TestProtectedResourceMetadataRoute(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	api.MountProtected(mux, api.RoutesConfig{
		Issuer:           "http://localhost:8080",
		Resource:         "https://api.example.com",
		RequiredAudience: "https://api.example.com",
		Validator:        &bearer.Validator{Realm: "test"},
	})
	req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d", rr.Code)
	}
	var doc map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["resource"] != "https://api.example.com" {
		t.Fatalf("resource %v", doc["resource"])
	}
}

func TestAPIMeRequiresBearer(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	api.MountProtected(mux, api.RoutesConfig{
		Issuer:    "http://localhost:8080",
		Resource:  "https://api.example.com",
		Validator: &bearer.Validator{Realm: "test"},
	})
	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", rr.Code)
	}
	if rr.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("expected WWW-Authenticate")
	}
}