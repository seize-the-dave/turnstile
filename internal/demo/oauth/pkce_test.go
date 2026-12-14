package oauth_test

import (
	"strings"
	"testing"

	"go-auth/internal/demo/oauth"
	"go-auth/internal/oauth2"
)

func TestNewCodeVerifierAndS256(t *testing.T) {
	t.Parallel()
	v, err := oauth.NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	if len(v) < 43 {
		t.Fatalf("verifier too short: %q", v)
	}
	ch := oauth.S256Challenge(v)
	if ch == "" || ch == v {
		t.Fatalf("challenge %q", ch)
	}
	if err := oauth2.VerifyPKCE(v, &oauth2.PKCE{Challenge: ch, Method: oauth2.CodeChallengeS256}); err != nil {
		t.Fatal(err)
	}
}

func TestBuildAuthorizeURL(t *testing.T) {
	t.Parallel()
	u, err := oauth.BuildAuthorizeURL("http://localhost:8080/authorize", oauth.AuthorizeParams{
		ClientID:            "c1",
		RedirectURI:         "http://localhost:9000/callback",
		Scope:               "openid",
		State:               "st",
		CodeChallenge:       "challenge",
		CodeChallengeMethod: "S256",
		Resource:            "https://api.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"response_type=code", "client_id=c1", "code_challenge=challenge", "resource="} {
		if !strings.Contains(u, want) {
			t.Fatalf("url %q missing %q", u, want)
		}
	}
}