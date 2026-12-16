package http

import (
	"encoding/json"
	"net/http"
	"strings"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
)

// handlePAR handles POST /par per RFC 9126 section 2
// (https://www.rfc-editor.org/rfc/rfc9126#section-2), authenticating the client
// and storing authorization request parameters behind a short-lived, single-use
// request_uri.
//
// RFC 9126 section 2.2 (https://www.rfc-editor.org/rfc/rfc9126#section-2.2):
//
//	"The "request_uri" value MUST be bound to the client that posted the
//	authorization request."
//
// Successful responses return HTTP 201 Created with Cache-Control: no-store and
// Pragma: no-cache per RFC 9126 section 2.2 and RFC 6749 section 5.1.
func (s *Server) handlePAR(w http.ResponseWriter, r *http.Request) {
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if inst.PAR == nil {
		writeTokenError(w, oauth2.NewError(oauth2.ErrServerError, "PAR not configured"), false)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		writeTokenError(w, oauth2.NewError(oauth2.ErrInvalidRequest, "content-type must be application/x-www-form-urlencoded"), false)
		return
	}
	params, err := parseFormRequest(r)
	if err != nil {
		writeTokenError(w, oauth2.AsOAuthError(err), false)
		return
	}
	basicID, basicSecret, _ := service.ParseBasicAuth(r.Header.Get("Authorization"))
	req := service.PARRequest{
		AuthorizeRequest: oauth2.AuthorizeRequest{
			ResponseType:        oauth2.ResponseType(params.Get("response_type")),
			ClientID:            params.Get("client_id"),
			RedirectURI:         params.Get("redirect_uri"),
			Scope:               oauth2.ParseScope(params.Get("scope")),
			State:               params.Get("state"),
			CodeChallenge:       params.Get("code_challenge"),
			CodeChallengeMethod: params.Get("code_challenge_method"),
			Resources:           params["resource"],
			RequestURI:          params.Get("request_uri"),
			Request:             params.Get("request"),
			Nonce:               params.Get("nonce"),
			ACRValues:           oauth2.ParseACRValues(params.Get("acr_values")),
		},
		ClientSecret: params.Get("client_secret"),
	}
	if maxAge, set, errMax := oauth2.ParseMaxAge(params.Get("max_age")); errMax != nil {
		writeTokenError(w, errMax, false)
		return
	} else if set {
		req.MaxAge = maxAge
		req.MaxAgeSet = true
	}
	if raw := params.Get("authorization_details"); raw != "" {
		details, errDetails := oauth2.ParseAuthorizationDetails(raw)
		if errDetails != nil {
			writeTokenError(w, errDetails, false)
			return
		}
		req.AuthorizationDetails = details
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		req.ClientCertificate = r.TLS.PeerCertificates[0]
	}
	resp, err := inst.PAR.Push(r.Context(), req, basicID, basicSecret)
	if err != nil {
		invalidClient := oauth2.AsOAuthError(err).Code == oauth2.ErrInvalidClient
		writeTokenError(w, err, invalidClient)
		return
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"request_uri": resp.RequestURI,
		"expires_in":  resp.ExpiresIn,
	})
}
