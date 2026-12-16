package oauth2_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jws"
	"go-auth/internal/oauth2"
)

func TestValidateBackChannelLogoutURI(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		uri     string
		wantErr bool
	}{
		{name: "valid https", uri: "https://rp.example.com/backchannel-logout"},
		{name: "valid https with port and path", uri: "https://rp.example.com:8443/oidc/logout"},
		{name: "valid loopback localhost http", uri: "http://localhost:9000/backchannel-logout"},
		{name: "valid loopback 127.0.0.1 http", uri: "http://127.0.0.1:9000/logout"},
		{name: "empty", uri: "", wantErr: true},
		{name: "relative", uri: "/backchannel-logout", wantErr: true},
		{name: "fragment rejected", uri: "https://rp.example.com/logout#frag", wantErr: true},
		{name: "non-loopback http rejected", uri: "http://rp.example.com/logout", wantErr: true},
		{name: "non-http scheme rejected", uri: "ftp://rp.example.com/logout", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := oauth2.ValidateBackChannelLogoutURI(tc.uri)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %q, got nil", tc.uri)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.uri, err)
			}
		})
	}
}

func TestBuildSignVerifyLogoutToken(t *testing.T) {
	t.Parallel()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	keys := jwa.NewKeySet()
	if err := keys.Add(jwa.Key{ID: "bc-sig-1", Algorithm: "RS256", Private: priv}); err != nil {
		t.Fatalf("keys.Add: %v", err)
	}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	issuer := "https://op.example.com"
	clientID := "rp-1"

	t.Run("valid with sub and sid", func(t *testing.T) {
		claims, err := oauth2.BuildLogoutTokenClaims(issuer, clientID, "alice", "sid-123", "jti-1", now, now.Add(2*time.Minute))
		if err != nil {
			t.Fatalf("BuildLogoutTokenClaims: %v", err)
		}
		compact, err := oauth2.SignLogoutToken(keys, claims)
		if err != nil {
			t.Fatalf("SignLogoutToken: %v", err)
		}
		tok, err := oauth2.VerifyLogoutToken(compact, keys, issuer, clientID, now.Add(30*time.Second))
		if err != nil {
			t.Fatalf("VerifyLogoutToken: %v", err)
		}
		if tok.Header.Type != oauth2.HeaderTypeLogoutJWT {
			t.Fatalf("typ = %q, want %q", tok.Header.Type, oauth2.HeaderTypeLogoutJWT)
		}
		if tok.Claims.Subject != "alice" {
			t.Fatalf("sub = %q, want alice", tok.Claims.Subject)
		}
		if got := oauth2.SessionIDFromClaims(tok.Claims); got != "sid-123" {
			t.Fatalf("sid = %q, want sid-123", got)
		}
	})

	t.Run("requires sub or sid", func(t *testing.T) {
		if _, err := oauth2.BuildLogoutTokenClaims(issuer, clientID, "", "", "jti-2", now, now.Add(time.Minute)); err == nil {
			t.Fatal("expected error when both sub and sid are empty")
		}
	})

	t.Run("rejects nonce claim", func(t *testing.T) {
		claims, err := oauth2.BuildLogoutTokenClaims(issuer, clientID, "alice", "sid-123", "jti-3", now, now.Add(2*time.Minute))
		if err != nil {
			t.Fatalf("BuildLogoutTokenClaims: %v", err)
		}
		claims.Private["nonce"] = "forbidden"
		compact, err := oauth2.SignLogoutToken(keys, claims)
		if err != nil {
			t.Fatalf("SignLogoutToken: %v", err)
		}
		if _, err := oauth2.VerifyLogoutToken(compact, keys, issuer, clientID, now); err == nil {
			t.Fatal("expected error for logout token containing nonce")
		}
	})

	t.Run("rejects wrong typ", func(t *testing.T) {
		claims, _ := oauth2.BuildLogoutTokenClaims(issuer, clientID, "alice", "sid-123", "jti-4", now, now.Add(2*time.Minute))
		payload, _ := json.Marshal(claims)
		compact, err := keys.SignCompact(jws.Header{Type: "at+jwt"}, payload)
		if err != nil {
			t.Fatalf("SignCompact: %v", err)
		}
		if _, err := oauth2.VerifyLogoutToken(compact, keys, issuer, clientID, now); err == nil {
			t.Fatal("expected error for wrong typ")
		}
	})

	t.Run("rejects expired token", func(t *testing.T) {
		claims, _ := oauth2.BuildLogoutTokenClaims(issuer, clientID, "alice", "sid-123", "jti-5", now, now.Add(time.Minute))
		compact, _ := oauth2.SignLogoutToken(keys, claims)
		if _, err := oauth2.VerifyLogoutToken(compact, keys, issuer, clientID, now.Add(2*time.Minute)); err == nil {
			t.Fatal("expected error for expired logout token")
		}
	})

	t.Run("rejects wrong audience", func(t *testing.T) {
		claims, _ := oauth2.BuildLogoutTokenClaims(issuer, clientID, "alice", "sid-123", "jti-6", now, now.Add(time.Minute))
		compact, _ := oauth2.SignLogoutToken(keys, claims)
		if _, err := oauth2.VerifyLogoutToken(compact, keys, issuer, "other-rp", now); err == nil {
			t.Fatal("expected error for wrong audience")
		}
	})
}

func TestHTTPBackChannelLogoutSender(t *testing.T) {
	t.Parallel()

	t.Run("delivers form-encoded logout_token", func(t *testing.T) {
		var gotToken, gotCT string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("method = %s, want POST", r.Method)
			}
			gotCT = r.Header.Get("Content-Type")
			if err := r.ParseForm(); err != nil {
				t.Errorf("ParseForm: %v", err)
			}
			gotToken = r.PostForm.Get("logout_token")
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		sender := &oauth2.HTTPBackChannelLogoutSender{
			Client:         srv.Client(),
			MaxAttempts:    2,
			InitialBackoff: time.Millisecond,
		}
		if err := sender.SendLogoutToken(context.Background(), srv.URL, "eyJ.logout.tok"); err != nil {
			t.Fatalf("SendLogoutToken: %v", err)
		}
		if gotCT != "application/x-www-form-urlencoded" {
			t.Fatalf("Content-Type = %q, want application/x-www-form-urlencoded", gotCT)
		}
		if gotToken != "eyJ.logout.tok" {
			t.Fatalf("logout_token = %q, want eyJ.logout.tok", gotToken)
		}
	})

	t.Run("retries on 503 then succeeds", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		sender := &oauth2.HTTPBackChannelLogoutSender{
			Client:         srv.Client(),
			MaxAttempts:    3,
			InitialBackoff: time.Millisecond,
		}
		if err := sender.SendLogoutToken(context.Background(), srv.URL, "tok"); err != nil {
			t.Fatalf("SendLogoutToken: %v", err)
		}
		if got := attempts.Load(); got != 3 {
			t.Fatalf("attempts = %d, want 3", got)
		}
	})

	t.Run("does not retry 400 Bad Request", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer srv.Close()

		sender := &oauth2.HTTPBackChannelLogoutSender{
			Client:         srv.Client(),
			MaxAttempts:    3,
			InitialBackoff: time.Millisecond,
		}
		if err := sender.SendLogoutToken(context.Background(), srv.URL, "tok"); err == nil {
			t.Fatal("expected error on 400 Bad Request")
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1 (no retry on 400)", got)
		}
	})
}
