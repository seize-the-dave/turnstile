package http

import (
	"net/http"

	"go-auth/internal/oauth2"
	"go-auth/pkg/oauth2/bearer"
)

// handleUserInfo handles GET and POST /userinfo per OpenID Connect Core 1.0
// section 5.3 (https://openid.net/specs/openid-connect-core-1_0.html#UserInfo)
// using RFC 6750 Bearer token authentication
// (https://www.rfc-editor.org/rfc/rfc6750#section-2).
//
// RFC 6750 section 3 (https://www.rfc-editor.org/rfc/rfc6750#section-3):
//
//	"If the protected resource request does not include authentication
//	credentials or does not contain an access token that enables access
//	to the protected resource, the resource server MUST include the HTTP
//	"WWW-Authenticate" response header field; it MAY include it in
//	response to other conditions as well."
//
// Missing/invalid tokens return 401 Unauthorized and insufficient scope returns
// 403 Forbidden with a Bearer WWW-Authenticate challenge (RFC 6750 section 3.1).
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
