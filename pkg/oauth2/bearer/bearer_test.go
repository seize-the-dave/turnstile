package bearer_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go-auth/internal/oauth2"
	"go-auth/internal/store/memory"
	"go-auth/pkg/oauth2/bearer"
)

func TestTokenFromRequest(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest(http.MethodGet, "https://rs.example/api", nil)
	req.Header.Set("Authorization", "Bearer abc.def.ghi")
	tok, err := bearer.TokenFromRequest(req)
	if err != nil || tok != "abc.def.ghi" {
		t.Fatalf("tok=%q err=%v", tok, err)
	}
	req.Header.Set("Authorization", "Basic x")
	if _, err := bearer.TokenFromRequest(req); err == nil {
		t.Fatal("expected scheme error")
	}
}

func TestValidatorOpaqueTokenAndChallenge(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := memory.NewTokenStore()
	plain, _ := oauth2.DefaultTokenGenerator{}.AccessToken()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	_ = store.SaveAccessToken(ctx, plain, &oauth2.AccessToken{
		TokenHash:     oauth2.HashToken(plain),
		ClientID:      "c1",
		Scope:         oauth2.ParseScope("api.read"),
		ResourceOwner: "user-1",
		Resources:     []string{"https://rs.example"},
		IssuedAt:      now,
		ExpiresAt:     now.Add(time.Hour),
	})
	v := &bearer.Validator{
		Tokens: store,
		Clock:  clockFunc(func() time.Time { return now }),
		Realm:  "api",
	}
	res, err := v.ValidateAccessToken(ctx, plain)
	if err != nil || !res.Active || res.ClientID != "c1" || res.Sub != "user-1" {
		t.Fatalf("res=%+v err=%v", res, err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://rs.example/api", nil)
	rr := httptest.NewRecorder()
	v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := bearer.ResultFromContext(r.Context())
		if !ok || got.ClientID != "c1" {
			t.Fatalf("context result %+v ok=%v", got, ok)
		}
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", rr.Code)
	}
	if wa := rr.Header().Get("WWW-Authenticate"); wa == "" || wa[:6] != "Bearer" {
		t.Fatalf("WWW-Authenticate %q", wa)
	}

	req.Header.Set("Authorization", "Bearer "+plain)
	rr = httptest.NewRecorder()
	v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("status %d", rr.Code)
	}
}

func TestStepUpChallengeWWWAuthenticate(t *testing.T) {
	t.Parallel()
	maxAge := 5
	ch := bearer.StepUpChallenge("api", "A different authentication level is required", "myACR", &maxAge)
	wa := ch.WWWAuthenticate()
	for _, want := range []string{
		`error="insufficient_user_authentication"`,
		`acr_values="myACR"`,
		`max_age="5"`,
	} {
		if !strings.Contains(wa, want) {
			t.Fatalf("WWW-Authenticate %q missing %q", wa, want)
		}
	}
}

func TestResourceMetadataWWWAuthenticate(t *testing.T) {
	t.Parallel()
	metaURL := "https://rs.example/.well-known/oauth-protected-resource"
	err := &bearer.Error{
		Code:             bearer.ErrInvalidToken,
		Description:      "token expired",
		Realm:            "api",
		ResourceMetadata: metaURL,
	}
	wa := err.WWWAuthenticate()
	want := `resource_metadata="https://rs.example/.well-known/oauth-protected-resource"`
	if !strings.Contains(wa, want) {
		t.Fatalf("WWW-Authenticate %q missing %q", wa, want)
	}

	v := &bearer.Validator{Realm: "api", ResourceMetadata: metaURL}
	req := httptest.NewRequest(http.MethodGet, "https://rs.example/api", nil)
	rr := httptest.NewRecorder()
	v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", rr.Code)
	}
	if wa := rr.Header().Get("WWW-Authenticate"); !strings.Contains(wa, want) {
		t.Fatalf("WWW-Authenticate %q missing %q", wa, want)
	}
}

type clockFunc func() time.Time

func (c clockFunc) Now() time.Time { return c() }

func ExampleTokenFromRequest() {
	req := httptest.NewRequest(http.MethodGet, "https://rs.example/api", nil)
	req.Header.Set("Authorization", "Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig")
	tok, err := bearer.TokenFromRequest(req)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println(tok)
	// Output: eyJhbGciOiJSUzI1NiJ9.payload.sig
}

func ExampleStepUpChallenge() {
	maxAge := 5
	ch := bearer.StepUpChallenge(
		"api",
		"A different authentication level is required",
		"urn:mace:incommon:iap:silver",
		&maxAge,
	)
	fmt.Println(ch.WWWAuthenticate())
	// Output: Bearer realm="api", error="insufficient_user_authentication", error_description="A different authentication level is required", acr_values="urn:mace:incommon:iap:silver", max_age="5"
}
