package http

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"go-auth/internal/oauth2"
)

// handleRegister handles POST /register per RFC 7591 section 3
// (https://www.rfc-editor.org/rfc/rfc7591#section-3), authenticating an
// optional Bearer initial access token (RFC 7591 section 3.1.1) and returning
// HTTP 201 Created with Cache-Control: no-store and Pragma: no-cache.
//
// RFC 7591 section 3.2.1 (https://www.rfc-editor.org/rfc/rfc7591#section-3.2.1):
//
//	"The successful registration response uses an HTTP 201 Created status
//	code with a body of type "application/json" consisting of a single
//	JSON object [RFC7159] with all parameters as top-level members of the
//	object."
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if inst.Registration == nil {
		writeTokenError(w, oauth2.NewError(oauth2.ErrServerError, "registration endpoint unavailable"), false)
		return
	}
	ct := r.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(ct, "application/json") {
		writeTokenError(w, oauth2.NewError(oauth2.ErrInvalidRequest, "content-type must be application/json"), false)
		return
	}

	var req oauth2.RegistrationRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes))
	if err := dec.Decode(&req); err != nil {
		writeTokenError(w, oauth2.NewError(oauth2.ErrInvalidClientMetadata, "invalid JSON client metadata"), false)
		return
	}

	resp, err := inst.Registration.Register(r.Context(), req, bearerAccessToken(r.Header.Get("Authorization")))
	if err != nil {
		writeRegistrationError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusCreated)
	_ = writeJSON(w, resp)
}

// handleRegisterClient handles GET, PUT, and DELETE /register/{client_id} per
// RFC 7592 section 2 (https://www.rfc-editor.org/rfc/rfc7592#section-2).
//
// Every operation requires a valid Bearer registration access token in the
// Authorization header (RFC 7592 section 2 and RFC 6750 section 2.1).
// RFC 7592 section 2.3 (https://www.rfc-editor.org/rfc/rfc7592#section-2.3):
//
//	"If a client has been successfully deprovisioned, the authorization
//	server MUST respond with an HTTP 204 No Content message."
//
// All responses include Cache-Control: no-store and Pragma: no-cache because
// they may carry rotated client_secret or registration_access_token values.
func (s *Server) handleRegisterClient(w http.ResponseWriter, r *http.Request) {
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if inst.Registration == nil {
		writeTokenError(w, oauth2.NewError(oauth2.ErrServerError, "registration endpoint unavailable"), false)
		return
	}
	clientID, err := url.PathUnescape(r.PathValue("client_id"))
	if err != nil || clientID == "" {
		writeTokenError(w, oauth2.NewError(oauth2.ErrInvalidRequest, "client_id is required"), false)
		return
	}
	bearer := bearerAccessToken(r.Header.Get("Authorization"))

	switch r.Method {
	case http.MethodGet:
		resp, errRead := inst.Registration.Read(r.Context(), clientID, bearer)
		if errRead != nil {
			writeRegistrationError(w, errRead)
			return
		}
		writeRegistrationJSON(w, http.StatusOK, resp)
	case http.MethodPut:
		ct := r.Header.Get("Content-Type")
		if ct != "" && !strings.HasPrefix(ct, "application/json") {
			writeTokenError(w, oauth2.NewError(oauth2.ErrInvalidRequest, "content-type must be application/json"), false)
			return
		}
		var req oauth2.RegistrationUpdateRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes))
		if errDecode := dec.Decode(&req); errDecode != nil {
			writeTokenError(w, oauth2.NewError(oauth2.ErrInvalidClientMetadata, "invalid JSON client metadata"), false)
			return
		}
		resp, errUpdate := inst.Registration.Update(r.Context(), clientID, req, bearer)
		if errUpdate != nil {
			writeRegistrationError(w, errUpdate)
			return
		}
		writeRegistrationJSON(w, http.StatusOK, resp)
	case http.MethodDelete:
		if errDel := inst.Registration.Delete(r.Context(), clientID, bearer); errDel != nil {
			writeRegistrationError(w, errDel)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func writeRegistrationJSON(w http.ResponseWriter, status int, resp *oauth2.RegistrationResponse) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = writeJSON(w, resp)
}

// writeRegistrationError maps registration/management errors to RFC 7591
// section 3.2.2 (https://www.rfc-editor.org/rfc/rfc7591#section-3.2.2) and
// RFC 6750 section 3 (https://www.rfc-editor.org/rfc/rfc6750#section-3)
// responses, emitting a Bearer WWW-Authenticate header when the initial or
// registration access token is invalid.
func writeRegistrationError(w http.ResponseWriter, err error) {
	oe := oauth2.AsOAuthError(err)
	if oe.Code == oauth2.ErrInvalidToken {
		w.Header().Set("WWW-Authenticate", `Bearer realm="oauth", error="invalid_token"`)
	}
	writeTokenError(w, err, false)
}

func bearerAccessToken(authorization string) string {
	const prefix = "Bearer "
	if len(authorization) < len(prefix) || !strings.EqualFold(authorization[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(authorization[len(prefix):])
}
