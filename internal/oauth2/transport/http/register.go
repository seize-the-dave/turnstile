package http

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"go-auth/internal/oauth2"
)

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
