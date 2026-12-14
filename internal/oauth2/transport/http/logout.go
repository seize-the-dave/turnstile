package http

import (
	"net/http"

	"go-auth/internal/oauth2"
)

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if inst.Logout == nil {
		http.Error(w, "not configured", http.StatusInternalServerError)
		return
	}
	params, err := parseFormRequest(r)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	result, err := inst.Logout.Logout(r.Context(), oauth2.LogoutRequest{
		IDTokenHint:           params.Get("id_token_hint"),
		ClientID:              params.Get("client_id"),
		PostLogoutRedirectURI: params.Get("post_logout_redirect_uri"),
		State:                 params.Get("state"),
	})
	if err != nil {
		oe := oauth2.AsOAuthError(err)
		http.Error(w, oe.Error(), oe.HTTPStatus())
		return
	}
	if result.RedirectURI != "" {
		http.Redirect(w, r, result.RedirectURI, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("logged out"))
}
