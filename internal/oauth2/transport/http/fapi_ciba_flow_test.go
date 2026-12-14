package http_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jwk"
	"go-auth/internal/jws"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	oauthhttp "go-auth/internal/oauth2/transport/http"
	"go-auth/internal/store/memory"
)

func TestFAPICIBAFlow_PrivateKeyJWT_SignedRequest_DPoP(t *testing.T) {
	t.Parallel()

	clientPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	clientPubJWK, err := jwk.FromECDSAPublic(&clientPriv.PublicKey, "client-kid", "ES256", "sig")
	if err != nil {
		t.Fatalf("client jwk: %v", err)
	}

	dpopPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate dpop key: %v", err)
	}
	dpopPubJWK, err := jwk.FromECDSAPublic(&dpopPriv.PublicKey, "", "ES256", "sig")
	if err != nil {
		t.Fatalf("dpop jwk: %v", err)
	}

	issuer := "https://as.example.com"
	clientStore := memory.NewClientStore()
	clientStore.Register(&oauth2.Client{
		ID:                           "fapi-ciba-client",
		Type:                         oauth2.ClientConfidential,
		GrantTypes:                   []oauth2.GrantType{oauth2.GrantCIBA},
		Scopes:                       oauth2.ParseScope("openid profile"),
		TokenEndpointAuthMethod:      oauth2.ClientAuthPrivateKeyJWT,
		JWKS:                         &jwk.Set{Keys: []jwk.Key{clientPubJWK}},
		BackchannelTokenDeliveryMode: oauth2.CIBADeliveryPoll,
		FAPICIBA:                     true,
	})
	clientStore.Register(&oauth2.Client{
		ID:                           "weak-fapi-client",
		Type:                         oauth2.ClientConfidential,
		SecretHash:                   oauth2.HashToken("secret"),
		GrantTypes:                   []oauth2.GrantType{oauth2.GrantCIBA},
		Scopes:                       oauth2.ParseScope("openid"),
		TokenEndpointAuthMethod:      "client_secret_basic",
		BackchannelTokenDeliveryMode: oauth2.CIBADeliveryPoll,
		FAPICIBA:                     true,
	})

	cibaStore := memory.NewCIBAStore()
	tokenStore := memory.NewTokenStore()
	cfg := oauth2.DefaultConfig()
	cfg.CIBAPollInterval = time.Nanosecond
	gen := oauth2.DefaultTokenGenerator{}

	asPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks := jwa.NewKeySet()
	if err := ks.Add(jwa.Key{ID: "sig-1", Algorithm: "RS256", Private: asPriv}); err != nil {
		t.Fatal(err)
	}

	assertions := oauth2.NewDefaultAssertionRegistry(clientStore, nil)

	cibaSvc := &service.CIBAService{
		Clients:    clientStore,
		CIBA:       cibaStore,
		Generator:  gen,
		Auth:       memory.FixedAuthenticator{Owner: "user-fapi"},
		Assertions: assertions,
		Clock:      oauth2.RealClock{},
		Config:     cfg,
		Issuer:     issuer,
	}
	tokenSvc := &service.TokenService{
		Clients:    clientStore,
		Codes:      memory.NewCodeStore(),
		CIBA:       cibaStore,
		Tokens:     tokenStore,
		Generator:  gen,
		Assertions: assertions,
		Clock:      oauth2.RealClock{},
		Config:     cfg,
		Issuer:     issuer,
		IDTokens:   oauth2.KeySetIDTokenSigner{Keys: ks},
	}

	ts := httptest.NewServer((&oauthhttp.Server{
		Token:  tokenSvc,
		CIBA:   cibaSvc,
		Issuer: issuer,
	}).Handler())
	defer ts.Close()

	signClientAssertion := func(jti string) string {
		now := time.Now().UTC()
		payload, _ := json.Marshal(map[string]any{
			"iss": "fapi-ciba-client",
			"sub": "fapi-ciba-client",
			"aud": issuer,
			"iat": now.Unix(),
			"exp": now.Add(2 * time.Minute).Unix(),
			"jti": jti,
		})
		tok, errSign := jws.Sign(jws.Header{Algorithm: "ES256", KeyID: "client-kid", Type: "JWT"}, payload, jwa.ES256, clientPriv)
		if errSign != nil {
			t.Fatalf("sign assertion: %v", errSign)
		}
		return tok
	}

	// 1. Weak client auth (client_secret_basic) rejected in FAPI CIBA mode.
	form := url.Values{"login_hint": {"alice@example.com"}, "scope": {"openid"}}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/bc_authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("weak-fapi-client", "secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("weak auth status = %d, want 400", resp.StatusCode)
	}

	// 2. Missing signed request object rejected in FAPI CIBA mode.
	form = url.Values{
		"client_assertion_type": {oauth2.ClientAssertionTypeJWTBearer},
		"client_assertion":      {signClientAssertion("assert-1")},
		"login_hint":            {"alice@example.com"},
		"scope":                 {"openid"},
	}
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/bc_authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsigned request status = %d, want 400", resp.StatusCode)
	}

	// 3. Valid FAPI CIBA backchannel auth with private_key_jwt + signed request JWT.
	now := time.Now().UTC()
	reqObjPayload, _ := json.Marshal(map[string]any{
		"iss":             "fapi-ciba-client",
		"aud":             issuer,
		"iat":             now.Unix(),
		"nbf":             now.Unix(),
		"exp":             now.Add(5 * time.Minute).Unix(),
		"jti":             "req-jti-1",
		"scope":           "openid profile",
		"login_hint":      "alice@example.com",
		"binding_message": "FAPI-99",
		"nonce":           "fapi-nonce",
	})
	reqObj, err := jws.Sign(jws.Header{Algorithm: "ES256", KeyID: "client-kid", Type: "JWT"}, reqObjPayload, jwa.ES256, clientPriv)
	if err != nil {
		t.Fatalf("sign request object: %v", err)
	}

	form = url.Values{
		"client_assertion_type": {oauth2.ClientAssertionTypeJWTBearer},
		"client_assertion":      {signClientAssertion("assert-2")},
		"request":               {reqObj},
	}
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/bc_authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var authResp struct {
		AuthReqID string `json:"auth_req_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&authResp); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || authResp.AuthReqID == "" {
		t.Fatalf("bc_authorize status=%d auth_req_id=%q", resp.StatusCode, authResp.AuthReqID)
	}

	// 4. Approve the backchannel request.
	approveForm := url.Values{"auth_req_id": {authResp.AuthReqID}}
	resp, err = http.PostForm(ts.URL+"/ciba", approveForm)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve status = %d", resp.StatusCode)
	}

	// 5. Token poll without DPoP or mTLS cert rejected in FAPI CIBA mode.
	tokForm := url.Values{
		"grant_type":            {string(oauth2.GrantCIBA)},
		"auth_req_id":           {authResp.AuthReqID},
		"client_assertion_type": {oauth2.ClientAssertionTypeJWTBearer},
		"client_assertion":      {signClientAssertion("assert-3")},
	}
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/token", strings.NewReader(tokForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unconstrained token status = %d, want 400", resp.StatusCode)
	}

	// 6. Token poll with DPoP proof succeeds and returns DPoP-bound token + ID Token.
	dpopPayload, _ := json.Marshal(map[string]any{
		"jti": "dpop-jti-1",
		"htm": "POST",
		"htu": issuer + "/token",
		"iat": time.Now().UTC().Unix(),
	})
	dpopProof, err := jws.Sign(jws.Header{
		Type:      oauth2.DPoPProofJWTType,
		Algorithm: "ES256",
		Extra:     map[string]any{"jwk": dpopPubJWK},
	}, dpopPayload, jwa.ES256, dpopPriv)
	if err != nil {
		t.Fatalf("sign dpop: %v", err)
	}

	tokForm.Set("client_assertion", signClientAssertion("assert-4"))
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/token", strings.NewReader(tokForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", dpopProof)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		IDToken     string `json:"id_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokResp); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dpop token status = %d, want 200", resp.StatusCode)
	}
	if tokResp.AccessToken == "" || tokResp.TokenType != "DPoP" || tokResp.IDToken == "" {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}
}
