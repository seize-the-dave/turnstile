package http

import (
	"net/http"
	"strings"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/issuer"
)

func writeDiscoveryJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	// Discovery endpoints are read by browser-based clients (OIDC Discovery §3).
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET")
	_ = writeJSON(w, v)
}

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
