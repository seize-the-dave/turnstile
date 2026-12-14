package service_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"testing"

	"go-auth/internal/jwa"
	"go-auth/internal/jws"
	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestOpenIDConnectIDTokenAndUserInfo(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks := jwa.NewKeySet()
	if err := ks.Add(jwa.Key{ID: "sig-1", Algorithm: "RS256", Private: priv}); err != nil {
		t.Fatal(err)
	}

	secret := "sec"
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:           "oidc-client",
		SecretHash:   oauth2.HashToken(secret),
		Type:         oauth2.ClientConfidential,
		RedirectURIs: []string{"https://app/cb"},
		GrantTypes:   []oauth2.GrantType{oauth2.GrantAuthorizationCode, oauth2.GrantRefreshToken},
		Scopes:       oauth2.ParseScope("openid profile"),
	})
	codes := memory.NewCodeStore()
	tokens := memory.NewTokenStore()
	sessions := memory.NewSessionStore()
	authSvc := &service.AuthorizeService{
		Clients:  clients,
		Codes:    codes,
		Sessions: sessions,
		Tokens:   oauth2.DefaultTokenGenerator{},
		Auth:     memory.FixedAuthenticator{Owner: "alice"},
		Clock:    oauth2.RealClock{},
		Config:   oauth2.DefaultConfig(),
		Issuer:   "https://as.example",
	}
	tokSvc := &service.TokenService{
		Clients:   clients,
		Codes:     codes,
		Tokens:    tokens,
		Sessions:  sessions,
		Generator: oauth2.DefaultTokenGenerator{},
		Clock:     oauth2.RealClock{},
		Config:    oauth2.DefaultConfig(),
		Issuer:    "https://as.example",
		IDTokens:  oauth2.KeySetIDTokenSigner{Keys: ks},
	}

	ar, err := authSvc.Authorize(ctx, oauth2.AuthorizeRequest{
		ResponseType: oauth2.ResponseTypeCode,
		ClientID:     "oidc-client",
		RedirectURI:  "https://app/cb",
		Scope:        oauth2.ParseScope("openid profile"),
		Nonce:        "n-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tokSvc.Token(ctx, oauth2.TokenRequest{
		GrantType:    oauth2.GrantAuthorizationCode,
		Code:         ar.Code,
		RedirectURI:  "https://app/cb",
		ClientID:     "oidc-client",
		ClientSecret: secret,
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.IDToken == "" {
		t.Fatal("expected id_token")
	}
	compact, err := jws.ParseCompact(resp.IDToken)
	if err != nil {
		t.Fatal(err)
	}
	if compact.Header.Type != jwt.HeaderTypeJWT {
		t.Fatalf("typ=%q", compact.Header.Type)
	}
	var claims map[string]any
	if err := json.Unmarshal(compact.Payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "alice" || claims["aud"] != "oidc-client" || claims["nonce"] != "n-123" {
		t.Fatalf("claims=%v", claims)
	}
	if claims["iss"] != "https://as.example" {
		t.Fatalf("iss=%v", claims["iss"])
	}
	if sid, _ := claims["sid"].(string); sid == "" {
		t.Fatalf("expected sid claim, claims=%v", claims)
	}
	amr, ok := claims["amr"].([]any)
	if !ok || len(amr) != 1 || amr[0] != oauth2.AMRPassword {
		t.Fatalf("amr=%v", claims["amr"])
	}

	ui, err := tokSvc.UserInfo(ctx, resp.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if ui["sub"] != "alice" {
		t.Fatalf("userinfo=%v", ui)
	}
}
