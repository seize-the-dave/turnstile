package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"go-auth/internal/oauth2/issuer"
)

// StartTestServer starts an [httptest.Server] serving the full OAuth 2.0 /
// OIDC HTTP transport bound to inst. The listener address is registered in an
// isolated [issuer.Registry] along with any extraHosts (for example,
// "as.example.com") so tests can exercise Host-header multi-issuer routing
// (see ARCHITECTURE.md "Multi-issuer (hostname routing)").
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
