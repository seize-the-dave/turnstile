package oauth2_test

import (
	"testing"

	"go-auth/internal/oauth2"
)

func TestValidateRegisteredRedirectURINative(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		uri     string
		wantErr bool
	}{
		{name: "private-use", uri: "com.example.app:/oauth2redirect/provider"},
		{name: "claimed-https", uri: "https://app.example.com/oauth2redirect"},
		{name: "loopback-ipv4", uri: "http://127.0.0.1:51004/oauth2redirect"},
		{name: "loopback-ipv6", uri: "http://[::1]:61023/oauth2redirect"},
		{name: "localhost", uri: "http://localhost:8080/cb"},
		{name: "fragment", uri: "https://app.example.com/cb#x", wantErr: true},
		{name: "http-non-loopback", uri: "http://evil.example/cb", wantErr: true},
		{name: "custom-scheme-no-dot", uri: "myapp:/cb", wantErr: true},
		{name: "relative", uri: "/cb", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := oauth2.ValidateRegisteredRedirectURI(tc.uri, oauth2.ApplicationTypeNative)
			if tc.wantErr && err == nil {
				t.Fatal("expected error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestValidateRegisteredRedirectURIWeb(t *testing.T) {
	t.Parallel()
	if err := oauth2.ValidateRegisteredRedirectURI("https://spa.example/cb", oauth2.ApplicationTypeWeb); err != nil {
		t.Fatal(err)
	}
	if err := oauth2.ValidateRegisteredRedirectURI("http://127.0.0.1:3000/cb", oauth2.ApplicationTypeWeb); err != nil {
		t.Fatal(err)
	}
	if err := oauth2.ValidateRegisteredRedirectURI("com.example.app:/cb", oauth2.ApplicationTypeWeb); err == nil {
		t.Fatal("expected error for private-use on web")
	}
	if err := oauth2.ValidateRegisteredRedirectURI("http://spa.example/cb", oauth2.ApplicationTypeWeb); err == nil {
		t.Fatal("expected error for non-loopback http")
	}
}

func TestAllowsRedirectURILoopbackAnyPort(t *testing.T) {
	t.Parallel()
	c := &oauth2.Client{
		RedirectURIs: []string{"http://127.0.0.1:51004/oauth2redirect/example"},
	}
	if !c.AllowsRedirectURI("http://127.0.0.1:51004/oauth2redirect/example") {
		t.Fatal("exact match")
	}
	if !c.AllowsRedirectURI("http://127.0.0.1:61234/oauth2redirect/example") {
		t.Fatal("RFC 8252 §7.3: any loopback port must be accepted")
	}
	if c.AllowsRedirectURI("http://127.0.0.1:61234/other") {
		t.Fatal("path must still match")
	}
	if c.AllowsRedirectURI("http://192.168.1.1:61234/oauth2redirect/example") {
		t.Fatal("non-loopback must not match")
	}
}

func TestAllowsPostLogoutRedirectURI(t *testing.T) {
	t.Parallel()
	c := &oauth2.Client{
		PostLogoutRedirectURIs: []string{
			"https://app.example/logout",
			"http://127.0.0.1:51004/logged-out",
		},
	}
	if !c.AllowsPostLogoutRedirectURI("https://app.example/logout") {
		t.Fatal("exact https")
	}
	if !c.AllowsPostLogoutRedirectURI("http://127.0.0.1:61234/logged-out") {
		t.Fatal("loopback any port")
	}
	if c.AllowsPostLogoutRedirectURI("https://evil.example/logout") {
		t.Fatal("unregistered URI must be rejected")
	}
	if c.AllowsRedirectURI("https://app.example/logout") {
		t.Fatal("post-logout URIs must not satisfy AllowsRedirectURI")
	}
}

func TestAllowsRedirectURIExactNonLoopback(t *testing.T) {
	t.Parallel()
	c := &oauth2.Client{RedirectURIs: []string{"https://app.example/cb"}}
	if !c.AllowsRedirectURI("https://app.example/cb") {
		t.Fatal("exact https")
	}
	if c.AllowsRedirectURI("https://app.example/cb2") {
		t.Fatal("no wildcard paths")
	}
	if c.AllowsRedirectURI("https://app.example:443/cb") {
		t.Fatal("port change on non-loopback must not match")
	}
}

func TestRequirePKCES256(t *testing.T) {
	t.Parallel()
	if oauth2.RequirePKCES256(&oauth2.Client{ApplicationType: oauth2.ApplicationTypeNative}) != true {
		t.Fatal("native requires S256")
	}
	if oauth2.RequirePKCES256(&oauth2.Client{ApplicationType: oauth2.ApplicationTypeWeb}) != true {
		t.Fatal("web requires S256")
	}
	if oauth2.RequirePKCES256(&oauth2.Client{}) {
		t.Fatal("unspecified should allow plain")
	}
}
