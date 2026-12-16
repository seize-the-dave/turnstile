package oauth2_test

import (
	"net/url"
	"testing"

	"go-auth/internal/oauth2"
)

func TestValidateFrontChannelLogoutURI(t *testing.T) {
	t.Parallel()
	redirects := []string{"https://app.example/cb"}
	if err := oauth2.ValidateFrontChannelLogoutURI("https://app.example/frontchannel-logout", redirects, oauth2.ClientConfidential); err != nil {
		t.Fatal(err)
	}
	if err := oauth2.ValidateFrontChannelLogoutURI("https://evil.example/frontchannel-logout", redirects, oauth2.ClientConfidential); err == nil {
		t.Fatal("expected origin mismatch error")
	}
	if err := oauth2.ValidateFrontChannelLogoutURI("https://app.example/frontchannel-logout#x", redirects, oauth2.ClientConfidential); err == nil {
		t.Fatal("expected fragment error")
	}
	if err := oauth2.ValidateFrontChannelLogoutURI("http://app.example/frontchannel-logout", redirects, oauth2.ClientPublic); err == nil {
		t.Fatal("expected http rejection for public non-loopback")
	}
	loopback := []string{"http://127.0.0.1:9000/callback"}
	if err := oauth2.ValidateFrontChannelLogoutURI("http://127.0.0.1:9000/frontchannel-logout", loopback, oauth2.ClientPublic); err != nil {
		t.Fatal(err)
	}
}

func TestBuildFrontChannelLogoutURL(t *testing.T) {
	t.Parallel()
	got, err := oauth2.BuildFrontChannelLogoutURL("https://app.example/fl?x=1", "https://as.example", "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("iss") != "https://as.example" || u.Query().Get("sid") != "sess-1" || u.Query().Get("x") != "1" {
		t.Fatalf("query=%v", u.Query())
	}
	if _, err := oauth2.BuildFrontChannelLogoutURL("https://app.example/fl", "https://as.example", ""); err == nil {
		t.Fatal("expected missing sid error")
	}
}
