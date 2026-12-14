package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"go-auth/internal/oauth2/issuer"
)

// StartTestServer starts an httptest.Server bound to the given issuer instance.
// extraHosts registers additional Host header values (for example as.example.com).
func StartTestServer(t *testing.T, inst *issuer.Instance, extraHosts ...string) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	reg := issuer.NewEmptyRegistry()
	if err := reg.RegisterHost(srv.Listener.Addr().String(), inst); err != nil {
		t.Fatal(err)
	}
	for _, h := range extraHosts {
		if err := reg.RegisterHost(h, inst); err != nil {
			t.Fatal(err)
		}
	}
	srv.Config.Handler = (&Server{Registry: reg}).Handler()
	srv.Start()
	return srv
}