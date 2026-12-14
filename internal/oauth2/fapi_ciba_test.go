package oauth2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jwk"
	"go-auth/internal/jws"
)

func makeFAPICIBAClient(t *testing.T) (*Client, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	pubJWK, err := jwk.FromECDSAPublic(&priv.PublicKey, "kid-1", "ES256", "sig")
	if err != nil {
		t.Fatalf("jwk from pub: %v", err)
	}
	return &Client{
		ID:                      "fapi-ciba-client",
		Type:                    ClientConfidential,
		GrantTypes:              []GrantType{GrantCIBA},
		Scopes:                  ParseScope("openid profile"),
		TokenEndpointAuthMethod: ClientAuthPrivateKeyJWT,
		JWKS:                    &jwk.Set{Keys: []jwk.Key{pubJWK}},
		FAPICIBA:                true,
	}, priv
}

func signCIBARequest(t *testing.T, priv *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	tok, err := jws.Sign(jws.Header{Algorithm: "ES256", KeyID: "kid-1", Type: "JWT"}, payload, jwa.ES256, priv)
	if err != nil {
		t.Fatalf("sign jws: %v", err)
	}
	return tok
}

func TestValidateFAPICIBAClient(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		client  *Client
		wantErr bool
	}{
		{
			name:    "private_key_jwt poll allowed",
			client:  &Client{ID: "c1", TokenEndpointAuthMethod: ClientAuthPrivateKeyJWT, BackchannelTokenDeliveryMode: CIBADeliveryPoll},
			wantErr: false,
		},
		{
			name:    "tls_client_auth allowed",
			client:  &Client{ID: "c2", TokenEndpointAuthMethod: ClientAuthTLSClientAuth},
			wantErr: false,
		},
		{
			name:    "self_signed_tls_client_auth allowed",
			client:  &Client{ID: "c3", TokenEndpointAuthMethod: ClientAuthSelfSignedTLSClientAuth},
			wantErr: false,
		},
		{
			name:    "client_secret_basic rejected",
			client:  &Client{ID: "c4", TokenEndpointAuthMethod: "client_secret_basic"},
			wantErr: true,
		},
		{
			name:    "empty auth method rejected",
			client:  &Client{ID: "c5"},
			wantErr: true,
		},
		{
			name:    "push delivery rejected",
			client:  &Client{ID: "c6", TokenEndpointAuthMethod: ClientAuthPrivateKeyJWT, BackchannelTokenDeliveryMode: CIBADeliveryPush},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateFAPICIBAClient(tc.client)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateFAPICIBAClient() err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestValidateFAPICIBASenderConstrained(t *testing.T) {
	t.Parallel()

	if err := ValidateFAPICIBASenderConstrained(nil, nil); err == nil {
		t.Fatal("expected error when neither DPoP nor mTLS cert is present")
	}
	if err := ValidateFAPICIBASenderConstrained(&DPoPProof{Thumbprint: "abc"}, nil); err != nil {
		t.Fatalf("unexpected error with DPoP: %v", err)
	}
	if err := ValidateFAPICIBASenderConstrained(nil, &x509.Certificate{}); err != nil {
		t.Fatalf("unexpected error with mTLS cert: %v", err)
	}
}

func TestExpandCIBARequestObject_FAPIStrict(t *testing.T) {
	t.Parallel()

	client, priv := makeFAPICIBAClient(t)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	issuer := "https://as.example"

	validClaims := map[string]any{
		"iss":              client.ID,
		"aud":              issuer,
		"iat":              now.Unix(),
		"nbf":              now.Unix(),
		"exp":              now.Add(5 * time.Minute).Unix(),
		"jti":              "jti-123",
		"scope":            "openid profile",
		"login_hint":       "alice@example.com",
		"binding_message":  "PAY-42",
		"requested_expiry": 120,
		"nonce":            "nonce-1",
	}

	got, err := ExpandCIBARequestObject(signCIBARequest(t, priv, validClaims), client, issuer, now, true)
	if err != nil {
		t.Fatalf("ExpandCIBARequestObject valid: %v", err)
	}
	if got.LoginHint != "alice@example.com" || got.BindingMessage != "PAY-42" || got.RequestedExpiry != 120 || got.JTI != "jti-123" {
		t.Fatalf("unexpected claims: %+v", got)
	}

	badCases := []struct {
		name   string
		mutate func(m map[string]any)
	}{
		{"missing jti", func(m map[string]any) { delete(m, "jti") }},
		{"missing iat", func(m map[string]any) { delete(m, "iat") }},
		{"missing nbf", func(m map[string]any) { delete(m, "nbf") }},
		{"missing exp", func(m map[string]any) { delete(m, "exp") }},
		{"expired", func(m map[string]any) { m["exp"] = now.Add(-time.Second).Unix() }},
		{"nbf in future", func(m map[string]any) { m["nbf"] = now.Add(time.Minute).Unix() }},
		{"nbf too old", func(m map[string]any) { m["nbf"] = now.Add(-61 * time.Minute).Unix() }},
		{"lifetime > 60m", func(m map[string]any) { m["exp"] = now.Add(61 * time.Minute).Unix() }},
		{"wrong iss", func(m map[string]any) { m["iss"] = "other-client" }},
		{"wrong aud", func(m map[string]any) { m["aud"] = "https://other.example" }},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := make(map[string]any, len(validClaims))
			for k, v := range validClaims {
				m[k] = v
			}
			tc.mutate(m)
			if _, err := ExpandCIBARequestObject(signCIBARequest(t, priv, m), client, issuer, now, true); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
