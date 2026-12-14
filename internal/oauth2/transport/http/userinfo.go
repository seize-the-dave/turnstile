package http

import (
	"net/http"

	"go-auth/internal/oauth2"
	"go-auth/pkg/oauth2/bearer"
)

func (s *Server) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if inst.Token == nil {
		http.Error(w, "not configured", http.StatusInternalServerError)
		return
	}
	tok, err := bearer.TokenFromRequest(r)
	if err != nil {
		var be *bearer.Error
		if e, ok := err.(*bearer.Error); ok {
			be = e
		} else {
			be = &bearer.Error{Code: bearer.ErrInvalidRequest, Description: err.Error()}
		}
		w.Header().Set("WWW-Authenticate", be.WWWAuthenticate())
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	claims, err := inst.Token.UserInfo(r.Context(), tok)
	if err != nil {
		oe := oauth2.AsOAuthError(err)
		be := &bearer.Error{
			Code:        string(oe.Code),
			Description: oe.Description,
			Scope:       oauth2.ScopeOpenID,
		}
		switch oe.Code {
		case oauth2.ErrInsufficientScope:
			w.Header().Set("WWW-Authenticate", be.WWWAuthenticate())
			w.WriteHeader(http.StatusForbidden)
		case oauth2.ErrInvalidToken, oauth2.ErrInvalidRequest:
			w.Header().Set("WWW-Authenticate", be.WWWAuthenticate())
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = writeJSON(w, claims)
}
