package http

import (
	"net/http"

	"go-auth/internal/jwk"
)

// handleJWKS serves the issuer's public JSON Web Key Set at
// GET /.well-known/jwks.json per RFC 7517 section 5
// (https://www.rfc-editor.org/rfc/rfc7517#section-5) and RFC 8414 section 2
// (https://www.rfc-editor.org/rfc/rfc8414#section-2, jwks_uri).
//
// Only public key material is exposed; private keys are never serialized.
// Responses are cacheable for a short window (max-age=60) to balance key
// rotation visibility with verifier load (see ARCHITECTURE.md "Deployment
// guidance").
func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if inst.Keys == nil {
		w.Header().Set("Content-Type", "application/json")
		_ = writeJSON(w, jwk.Set{Keys: []jwk.Key{}})
		return
	}
	set, err := inst.Keys.PublicJWKS()
	if err != nil {
		if s.Logger != nil {
			s.Logger.ErrorContext(r.Context(), "jwks encode failed", "error", err)
		}
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=60")
	_ = writeJSON(w, set)
}
