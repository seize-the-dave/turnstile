package http_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"go-auth/internal/oauth2"
	"go-auth/internal/store/memory"
)

func TestOIDCSessionManagementFlow(t *testing.T) {
	t.Parallel()
	secret := "s3cret"
	redirectURI := "https://client.example/cb"
	inst := newTestIssuerInstance(t, "https://as.example.com", func(clientStore *memory.ClientStore) {
		clientStore.Register(&oauth2.Client{
			ID:           "test-client",
			SecretHash:   oauth2.HashToken(secret),
			Type:         oauth2.ClientConfidential,
			RedirectURIs: []string{redirectURI},
			GrantTypes: []oauth2.GrantType{
				oauth2.GrantAuthorizationCode,
			},
			Scopes: oauth2.ParseScope("openid profile"),
		})
	})
	srv := startTestServer(t, inst)
	defer srv.Close()

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Discovery metadata advertises check_session_iframe.
	discResp, err := client.Get(srv.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	defer discResp.Body.Close()
	if discResp.StatusCode != http.StatusOK {
		t.Fatalf("discovery status: %d", discResp.StatusCode)
	}
	var meta oauth2.OpenIDProviderMetadata
	if err := json.NewDecoder(discResp.Body).Decode(&meta); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	if meta.CheckSessionIframe != "https://as.example.com/check_session_iframe" {
		t.Fatalf("check_session_iframe = %q, want %q", meta.CheckSessionIframe, "https://as.example.com/check_session_iframe")
	}

	// 2. OP check_session_iframe endpoint serves embeddable HTML with postMessage handler.
	iframeResp, err := client.Get(srv.URL + "/check_session_iframe")
	if err != nil {
		t.Fatalf("check_session_iframe: %v", err)
	}
	defer iframeResp.Body.Close()
	if iframeResp.StatusCode != http.StatusOK {
		t.Fatalf("check_session_iframe status: %d", iframeResp.StatusCode)
	}
	if ct := iframeResp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("expected text/html, got %q", ct)
	}
	if xfo := iframeResp.Header.Get("X-Frame-Options"); xfo != "" {
		t.Fatalf("check_session_iframe must not set X-Frame-Options, got %q", xfo)
	}
	iframeBody, _ := io.ReadAll(iframeResp.Body)
	if !strings.Contains(string(iframeBody), oauth2.OPBrowserStateCookieName) || !strings.Contains(string(iframeBody), "postMessage") {
		t.Fatalf("check_session_iframe body missing expected postMessage / cookie logic")
	}

	// 3. OIDC /authorize returns session_state and sets op_browser_state cookie.
	authURL := srv.URL + "/authorize?" + url.Values{
		"response_type": {"code"},
		"client_id":     {"test-client"},
		"redirect_uri":  {redirectURI},
		"scope":         {"openid profile"},
		"state":         {"st-1"},
	}.Encode()
	authResp, err := client.Get(authURL)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	defer authResp.Body.Close()
	if authResp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status: %d", authResp.StatusCode)
	}
	loc, err := url.Parse(authResp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse location: %v", err)
	}
	code := loc.Query().Get("code")
	sessionState := loc.Query().Get("session_state")
	if code == "" || sessionState == "" {
		t.Fatalf("expected code and session_state, got code=%q session_state=%q", code, sessionState)
	}

	var opbsCookie *http.Cookie
	for _, c := range authResp.Cookies() {
		if c.Name == oauth2.OPBrowserStateCookieName {
			opbsCookie = c
			break
		}
	}
	if opbsCookie == nil || opbsCookie.Value == "" {
		t.Fatalf("expected %s cookie on authorize response", oauth2.OPBrowserStateCookieName)
	}
	if opbsCookie.HttpOnly {
		t.Fatalf("%s cookie must not be HttpOnly so check_session_iframe JS can read it", oauth2.OPBrowserStateCookieName)
	}
	if got := oauth2.CheckSessionState("test-client", "https://client.example", opbsCookie.Value, sessionState); got != oauth2.SessionStatusUnchanged {
		t.Fatalf("CheckSessionState = %q, want unchanged", got)
	}

	// 4. Token exchange returns ID token with sid matching op_browser_state.
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {redirectURI},
	}
	tokReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(form.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth("test-client", secret)
	tokResp, err := client.Do(tokReq)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	defer tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("token status: %d", tokResp.StatusCode)
	}
	var tokBody map[string]any
	if err := json.NewDecoder(tokResp.Body).Decode(&tokBody); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	idToken, _ := tokBody["id_token"].(string)
	parsed, err := oauth2.VerifyIDTokenHint(idToken, inst.Keys, inst.Issuer, "test-client")
	if err != nil {
		t.Fatalf("verify id_token: %v", err)
	}
	sid := oauth2.SessionIDFromClaims(parsed.Claims)
	if sid != opbsCookie.Value {
		t.Fatalf("id_token sid = %q, want %q (matching op_browser_state)", sid, opbsCookie.Value)
	}

	// 5. Non-OIDC /authorize omits session_state.
	nonOIDCResp, err := client.Get(srv.URL + "/authorize?" + url.Values{
		"response_type": {"code"},
		"client_id":     {"test-client"},
		"redirect_uri":  {redirectURI},
		"scope":         {"profile"},
	}.Encode())
	if err != nil {
		t.Fatalf("non-oidc authorize: %v", err)
	}
	defer nonOIDCResp.Body.Close()
	nonOIDCLoc, _ := url.Parse(nonOIDCResp.Header.Get("Location"))
	if ss := nonOIDCLoc.Query().Get("session_state"); ss != "" {
		t.Fatalf("expected no session_state for non-OIDC request, got %q", ss)
	}

	// 6. /logout clears op_browser_state cookie so session_state transitions to "changed".
	logoutResp, err := client.Get(srv.URL + "/logout?" + url.Values{
		"id_token_hint": {idToken},
	}.Encode())
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	defer logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("logout status: %d", logoutResp.StatusCode)
	}
	var cleared *http.Cookie
	for _, c := range logoutResp.Cookies() {
		if c.Name == oauth2.OPBrowserStateCookieName {
			cleared = c
			break
		}
	}
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("expected %s cookie to be cleared on logout, got %+v", oauth2.OPBrowserStateCookieName, cleared)
	}
	if got := oauth2.CheckSessionState("test-client", "https://client.example", "", sessionState); got != oauth2.SessionStatusChanged {
		t.Fatalf("CheckSessionState after logout = %q, want changed", got)
	}
}
