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

func TestRPInitiatedLogoutFlow(t *testing.T) {
	t.Parallel()
	secret := "s3cret"
	postLogout := "https://client.example/logged-out"
	inst := newTestIssuerInstance(t, "https://as.example.com", func(clientStore *memory.ClientStore) {
		clientStore.Register(&oauth2.Client{
			ID:                     "test-client",
			SecretHash:             oauth2.HashToken(secret),
			Type:                   oauth2.ClientConfidential,
			RedirectURIs:           []string{"https://client.example/cb"},
			PostLogoutRedirectURIs: []string{postLogout},
			GrantTypes: []oauth2.GrantType{
				oauth2.GrantAuthorizationCode,
				oauth2.GrantRefreshToken,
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

	authURL := srv.URL + "/authorize?" + url.Values{
		"response_type": {"code"},
		"client_id":     {"test-client"},
		"redirect_uri":  {"https://client.example/cb"},
		"scope":         {"openid profile"},
		"state":         {"xyz"},
	}.Encode()
	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	code := mustQuery(t, resp.Header.Get("Location")).Get("code")

	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {"https://client.example/cb"},
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("test-client", secret)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("token status %d body %s", resp.StatusCode, body)
	}
	var tok map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		t.Fatal(err)
	}
	idToken, _ := tok["id_token"].(string)
	accessToken, _ := tok["access_token"].(string)
	if idToken == "" || accessToken == "" {
		t.Fatalf("tokens: %v", tok)
	}

	logoutURL := srv.URL + "/logout?" + url.Values{
		"id_token_hint":            {idToken},
		"post_logout_redirect_uri": {postLogout},
		"state":                    {"bye"},
	}.Encode()
	resp, err = client.Get(logoutURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("logout status %d", resp.StatusCode)
	}
	loc := mustQuery(t, resp.Header.Get("Location"))
	if !strings.HasPrefix(resp.Header.Get("Location"), postLogout) {
		t.Fatalf("location %q", resp.Header.Get("Location"))
	}
	if loc.Get("state") != "bye" {
		t.Fatalf("state %q", loc.Get("state"))
	}

	uiReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+accessToken)
	uiResp, err := client.Do(uiReq)
	if err != nil {
		t.Fatal(err)
	}
	uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("userinfo after logout status %d", uiResp.StatusCode)
	}
}

func TestFrontChannelLogoutFlowRendersIframes(t *testing.T) {
	t.Parallel()
	secret := "s3cret"
	postLogout := "https://client.example/logged-out"
	frontChannel := "https://client.example/frontchannel-logout"
	inst := newTestIssuerInstance(t, "https://as.example.com", func(clientStore *memory.ClientStore) {
		clientStore.Register(&oauth2.Client{
			ID:                        "test-client",
			SecretHash:                oauth2.HashToken(secret),
			Type:                      oauth2.ClientConfidential,
			RedirectURIs:              []string{"https://client.example/cb"},
			PostLogoutRedirectURIs:    []string{postLogout},
			FrontChannelLogoutURI:     frontChannel,
			FrontChannelLogoutSessionRequired: true,
			GrantTypes: []oauth2.GrantType{
				oauth2.GrantAuthorizationCode,
				oauth2.GrantRefreshToken,
			},
			Scopes: oauth2.ParseScope("openid profile"),
		})
	})
	srv := startTestServer(t, inst)
	defer srv.Close()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	authURL := srv.URL + "/authorize?" + url.Values{
		"response_type": {"code"},
		"client_id":     {"test-client"},
		"redirect_uri":  {"https://client.example/cb"},
		"scope":         {"openid profile"},
	}.Encode()
	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	code := mustQuery(t, resp.Header.Get("Location")).Get("code")

	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {"https://client.example/cb"},
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("test-client", secret)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var tok map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	idToken, _ := tok["id_token"].(string)
	if idToken == "" {
		t.Fatal("missing id_token")
	}

	logoutURL := srv.URL + "/logout?" + url.Values{
		"id_token_hint":            {idToken},
		"post_logout_redirect_uri": {postLogout},
		"state":                    {"bye"},
	}.Encode()
	resp, err = client.Get(logoutURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("content-type %q", ct)
	}
	body, _ := io.ReadAll(resp.Body)
	htmlBody := string(body)
	if !strings.Contains(htmlBody, `iframe src="https://client.example/frontchannel-logout?`) {
		t.Fatalf("missing frontchannel iframe: %s", htmlBody)
	}
	if !strings.Contains(htmlBody, "iss=https") || !strings.Contains(htmlBody, "sid=") {
		t.Fatalf("missing iss/sid in iframe: %s", htmlBody)
	}
	if !strings.Contains(htmlBody, postLogout) {
		t.Fatalf("missing post-logout redirect: %s", htmlBody)
	}
}

func TestLogoutRejectsBadPostLogoutRedirect(t *testing.T) {
	t.Parallel()
	secret := "s3cret"
	inst := newTestIssuerInstance(t, "https://as.example.com", func(clientStore *memory.ClientStore) {
		clientStore.Register(&oauth2.Client{
			ID:                     "test-client",
			SecretHash:             oauth2.HashToken(secret),
			Type:                   oauth2.ClientConfidential,
			RedirectURIs:           []string{"https://client.example/cb"},
			PostLogoutRedirectURIs: []string{"https://client.example/logged-out"},
			GrantTypes:             []oauth2.GrantType{oauth2.GrantAuthorizationCode},
			Scopes:                 oauth2.ParseScope("openid"),
		})
	})
	srv := startTestServer(t, inst)
	defer srv.Close()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	authURL := srv.URL + "/authorize?" + url.Values{
		"response_type": {"code"},
		"client_id":     {"test-client"},
		"redirect_uri":  {"https://client.example/cb"},
		"scope":         {"openid"},
	}.Encode()
	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	code := mustQuery(t, resp.Header.Get("Location")).Get("code")

	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {"https://client.example/cb"},
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("test-client", secret)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var tok map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&tok)
	resp.Body.Close()
	idToken, _ := tok["id_token"].(string)

	logoutURL := srv.URL + "/logout?" + url.Values{
		"id_token_hint":            {idToken},
		"post_logout_redirect_uri": {"https://evil.example/phish"},
	}.Encode()
	resp, err = client.Get(logoutURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func mustQuery(t *testing.T, rawURL string) url.Values {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}
