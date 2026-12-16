package service_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/url"
	"testing"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestRPInitiatedLogoutRevokesTokensAndRedirects(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ks := testLogoutKeySet(t)
	secret := "sec"
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:                     "oidc-client",
		SecretHash:             oauth2.HashToken(secret),
		Type:                   oauth2.ClientConfidential,
		RedirectURIs:           []string{"https://app/cb"},
		PostLogoutRedirectURIs: []string{"https://app/logged-out"},
		FrontChannelLogoutURI:  "https://app/frontchannel-logout",
		GrantTypes:             []oauth2.GrantType{oauth2.GrantAuthorizationCode, oauth2.GrantRefreshToken},
		Scopes:                 oauth2.ParseScope("openid profile"),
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
	logoutSvc := &service.LogoutService{
		Clients:  clients,
		Tokens:   tokens,
		Sessions: sessions,
		Keys:     ks,
		Issuer:   "https://as.example",
	}

	ar, err := authSvc.Authorize(ctx, oauth2.AuthorizeRequest{
		ResponseType: oauth2.ResponseTypeCode,
		ClientID:     "oidc-client",
		RedirectURI:  "https://app/cb",
		Scope:        oauth2.ParseScope("openid profile"),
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

	result, err := logoutSvc.Logout(ctx, oauth2.LogoutRequest{
		IDTokenHint:           resp.IDToken,
		PostLogoutRedirectURI: "https://app/logged-out",
		State:                 "bye",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Subject != "alice" {
		t.Fatalf("subject=%q", result.Subject)
	}
	u, err := url.Parse(result.RedirectURI)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme+"://"+u.Host+u.Path != "https://app/logged-out" {
		t.Fatalf("redirect=%q", result.RedirectURI)
	}
	if u.Query().Get("state") != "bye" {
		t.Fatalf("state=%q", u.Query().Get("state"))
	}
	if len(result.FrontChannelLogoutURLs) != 1 {
		t.Fatalf("frontchannel urls=%v", result.FrontChannelLogoutURLs)
	}
	fc, err := url.Parse(result.FrontChannelLogoutURLs[0])
	if err != nil {
		t.Fatal(err)
	}
	if fc.Path != "/frontchannel-logout" {
		t.Fatalf("path=%q", fc.Path)
	}
	if fc.Query().Get("iss") != "https://as.example" {
		t.Fatalf("iss=%q", fc.Query().Get("iss"))
	}
	if fc.Query().Get("sid") == "" || fc.Query().Get("sid") != result.SessionID {
		t.Fatalf("sid=%q result.sid=%q", fc.Query().Get("sid"), result.SessionID)
	}

	intro, err := tokens.IntrospectToken(ctx, resp.AccessToken, oauth2.TokenTypeHintAccessToken, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if intro.Active {
		t.Fatal("access token should be revoked after logout")
	}
}

func TestRPInitiatedLogoutRejectsUnregisteredRedirect(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ks := testLogoutKeySet(t)
	clients := memory.NewClientStore()
	clients.Register(&oauth2.Client{
		ID:                     "oidc-client",
		Type:                   oauth2.ClientPublic,
		RedirectURIs:           []string{"https://app/cb"},
		PostLogoutRedirectURIs: []string{"https://app/logged-out"},
		GrantTypes:             []oauth2.GrantType{oauth2.GrantAuthorizationCode},
		Scopes:                 oauth2.ParseScope("openid"),
	})
	now := time.Now()
	hint, err := oauth2.KeySetIDTokenSigner{Keys: ks}.SignIDToken(oauth2.BuildIDTokenClaims(
		"https://as.example", "oidc-client", "alice", "", now, now, now.Add(time.Hour), nil, "", "",
	))
	if err != nil {
		t.Fatal(err)
	}
	logoutSvc := &service.LogoutService{
		Clients: clients,
		Tokens:  memory.NewTokenStore(),
		Keys:    ks,
		Issuer:  "https://as.example",
	}
	_, err = logoutSvc.Logout(ctx, oauth2.LogoutRequest{
		IDTokenHint:           hint,
		PostLogoutRedirectURI: "https://evil.example/phish",
	})
	if err == nil {
		t.Fatal("expected error")
	}
	oe := oauth2.AsOAuthError(err)
	if oe.Code != oauth2.ErrInvalidRequest {
		t.Fatalf("code=%s", oe.Code)
	}
}

func TestVerifyIDTokenHintAcceptsExpired(t *testing.T) {
	t.Parallel()
	ks := testLogoutKeySet(t)
	now := time.Now()
	expired := now.Add(-2 * time.Hour)
	hint, err := oauth2.KeySetIDTokenSigner{Keys: ks}.SignIDToken(oauth2.BuildIDTokenClaims(
		"https://as.example", "oidc-client", "alice", "", expired, expired, expired.Add(time.Hour), nil, "", "sess-1",
	))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := oauth2.VerifyIDTokenHint(hint, ks, "https://as.example", "oidc-client")
	if err != nil {
		t.Fatal(err)
	}
	if tok.Claims.Subject != "alice" {
		t.Fatalf("sub=%q", tok.Claims.Subject)
	}
	// Standard validation would reject expired tokens.
	if err := tok.Validate(jwt.ValidateOptions{ExpectedIssuer: "https://as.example", RequireExpiration: true}); err == nil {
		t.Fatal("expected standard validation to reject expired token")
	}
}

func TestRPInitiatedLogoutWithoutHintNoRedirect(t *testing.T) {
	t.Parallel()
	logoutSvc := &service.LogoutService{
		Clients: memory.NewClientStore(),
		Tokens:  memory.NewTokenStore(),
		Keys:    testLogoutKeySet(t),
		Issuer:  "https://as.example",
	}
	result, err := logoutSvc.Logout(context.Background(), oauth2.LogoutRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if result.RedirectURI != "" {
		t.Fatalf("unexpected redirect %q", result.RedirectURI)
	}
}

func testLogoutKeySet(t *testing.T) *jwa.KeySet {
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
