package http

import (
	"net/http"
	"strings"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/issuer"
)

// writeDiscoveryJSON encodes a discovery metadata document as application/json
// with permissive CORS headers for browser-based OAuth/OIDC clients per
// OpenID Connect Discovery 1.0 section 3
// (https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig),
// RFC 8414 section 3.2 (https://www.rfc-editor.org/rfc/rfc8414#section-3.2),
// and RFC 9728 section 3.2 (https://www.rfc-editor.org/rfc/rfc9728#section-3.2).
func writeDiscoveryJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	// Discovery endpoints are read by browser-based clients (OIDC Discovery §3).
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET")
	_ = writeJSON(w, v)
}

// handleAuthorizationServerMetadata serves GET /.well-known/oauth-authorization-server
// per RFC 8414 section 3 (https://www.rfc-editor.org/rfc/rfc8414#section-3).
func (s *Server) handleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	meta := oauth2.BuildAuthorizationServerMetadata(inst.Issuer)
	if inst.Keys != nil {
		if algs := inst.Keys.Algorithms(); len(algs) > 0 {
			meta.IntrospectionSigningAlgValuesSupported = algs
		}
	}
	if resources := protectedResourceIDs(inst); len(resources) > 0 {
		meta.ProtectedResources = resources
	}
	writeDiscoveryJSON(w, meta)
}

func protectedResourceIDs(inst *issuer.Instance) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(raw string) {
		id, err := oauth2.NormalizeResourceIdentifier(raw)
		if err != nil {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	for _, id := range inst.ProtectedResources {
		add(id)
	}
	for _, doc := range inst.ProtectedResourceMetadata {
		add(doc.Resource)
	}
	return out
}

// handleProtectedResourceMetadata serves GET /.well-known/oauth-protected-resource
// (and path-suffixed variants) per RFC 9728 section 3
// (https://www.rfc-editor.org/rfc/rfc9728#section-3).
//
// RFC 9728 section 3.2 (https://www.rfc-editor.org/rfc/rfc9728#section-3.2):
//
//	"A successful response MUST use the 200 OK HTTP status code and return
//	a JSON object using the application/json content type that contains a
//	set of metadata parameters as its members that are a subset of the
//	metadata parameters defined in Section 2."
func (s *Server) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	requestURL := scheme + "://" + r.Host + r.URL.RequestURI()
	expected, err := oauth2.ResourceIdentifierFromMetadataRequest(requestURL, "")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	for _, doc := range inst.ProtectedResourceMetadata {
		if err := oauth2.ValidateProtectedResourceMetadata(doc, expected); err == nil {
			writeDiscoveryJSON(w, doc)
			return
		}
	}
	http.NotFound(w, r)
}

// handleOpenIDConfiguration serves GET /.well-known/openid-configuration per
// OpenID Connect Discovery 1.0 section 4
// (https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig).
func (s *Server) handleOpenIDConfiguration(w http.ResponseWriter, r *http.Request) {
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	var algs []string
	if inst.Keys != nil {
		algs = inst.Keys.Algorithms()
	}
	meta := oauth2.BuildOpenIDProviderMetadata(inst.Issuer, algs)
	writeDiscoveryJSON(w, meta)
}
