package oauth2

import "testing"

func TestOriginFromRedirectURI(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		uri     string
		want    string
		wantErr bool
	}{
		{name: "https default port", uri: "https://app.example.com:443/cb", want: "https://app.example.com"},
		{name: "http default port", uri: "http://app.example.com:80/cb", want: "http://app.example.com"},
		{name: "custom port", uri: "http://localhost:9000/callback?foo=1", want: "http://localhost:9000"},
		{name: "ipv6 loopback", uri: "http://[::1]:8080/cb", want: "http://[::1]:8080"},
		{name: "uppercase normalized", uri: "HTTPS://APP.EXAMPLE.COM/cb", want: "https://app.example.com"},
		{name: "empty", uri: "", wantErr: true},
		{name: "relative", uri: "/callback", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := OriginFromRedirectURI(tc.uri)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("OriginFromRedirectURI(%q) = %q, want %q", tc.uri, got, tc.want)
			}
		})
	}
}

func TestSessionStateLifecycle(t *testing.T) {
	t.Parallel()
	ss, err := NewSessionState("demo-client", "http://localhost:9000/callback", "sid-123")
	if err != nil {
		t.Fatalf("NewSessionState: %v", err)
	}
	if got := CheckSessionState("demo-client", "http://localhost:9000", "sid-123", ss); got != SessionStatusUnchanged {
		t.Fatalf("expected unchanged, got %q", got)
	}
	if got := CheckSessionState("demo-client", "http://localhost:9000", "sid-other", ss); got != SessionStatusChanged {
		t.Fatalf("expected changed on different opbs, got %q", got)
	}
	if got := CheckSessionState("demo-client", "http://localhost:9000", "", ss); got != SessionStatusChanged {
		t.Fatalf("expected changed on cleared opbs, got %q", got)
	}
	if got := CheckSessionState("other-client", "http://localhost:9000", "sid-123", ss); got != SessionStatusChanged {
		t.Fatalf("expected changed on different client_id, got %q", got)
	}
	if got := CheckSessionState("demo-client", "https://evil.example", "sid-123", ss); got != SessionStatusChanged {
		t.Fatalf("expected changed on different origin, got %q", got)
	}
	if got := CheckSessionState("demo-client", "http://localhost:9000", "sid-123", "malformed"); got != SessionStatusError {
		t.Fatalf("expected error on malformed session_state, got %q", got)
	}
}
