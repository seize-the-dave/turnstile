package http

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
)

// handleBackchannelAuthentication handles POST /bc_authorize per OpenID
// Connect Client-Initiated Backchannel Authentication (CIBA) Core 1.0 section 7
// (https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7).
//
// Requests must be application/x-www-form-urlencoded, authenticate the client
// (Basic, form, JWT/SAML assertion, or mTLS), and receive a JSON response with
// Cache-Control: no-store containing auth_req_id, expires_in, and interval
// (paraphrase).
func (s *Server) handleBackchannelAuthentication(w http.ResponseWriter, r *http.Request) {
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if inst.CIBA == nil {
		writeTokenError(w, oauth2.NewError(oauth2.ErrServerError, "CIBA not configured"), false)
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
	req := service.CIBARequest{
		ClientID:            params.Get("client_id"),
		ClientSecret:        params.Get("client_secret"),
		ClientAssertion:     params.Get("client_assertion"),
		ClientAssertionType: params.Get("client_assertion_type"),
		Request:             params.Get("request"),
		Scope:               oauth2.ParseScope(params.Get("scope")),
		LoginHint:           params.Get("login_hint"),
		IDTokenHint:         params.Get("id_token_hint"),
		LoginHintToken:      params.Get("login_hint_token"),
		BindingMessage:      params.Get("binding_message"),
		UserCode:            params.Get("user_code"),
		Resources:           params["resource"],
		Nonce:               params.Get("nonce"),
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		req.ClientCertificate = r.TLS.PeerCertificates[0]
	}
	if raw := params.Get("requested_expiry"); raw != "" {
		sec, errExp := strconv.Atoi(raw)
		if errExp != nil || sec <= 0 {
			writeTokenError(w, oauth2.NewError(oauth2.ErrInvalidRequest, "invalid requested_expiry"), false)
			return
		}
		req.RequestedExpiry = sec
	}
	resp, err := inst.CIBA.RequestBackchannelAuth(r.Context(), req, basicID, basicSecret)
	if err != nil {
		invalidClient := oauth2.AsOAuthError(err).Code == oauth2.ErrInvalidClient
		writeTokenError(w, err, invalidClient)
		return
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = writeJSON(w, cibaAuthenticationResponseJSON(resp))
}

// handleCIBAVerification serves the demo out-of-band approval form at
// GET/POST /ciba so integrators can approve pending CIBA auth_req_id requests
// without a separate authentication device (see ARCHITECTURE.md).
func (s *Server) handleCIBAVerification(w http.ResponseWriter, r *http.Request) {
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if inst.CIBA == nil {
		http.Error(w, "CIBA not configured", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeCIBAForm(w, r.URL.Query().Get("auth_req_id"), "")
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			writeCIBAForm(w, "", "invalid form")
			return
		}
		authReqID := r.FormValue("auth_req_id")
		if err := inst.CIBA.VerifyAuthReq(r.Context(), authReqID); err != nil {
			oe := oauth2.AsOAuthError(err)
			writeCIBAForm(w, authReqID, oe.Description)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintln(w, "<!DOCTYPE html><html><body><p>Backchannel authentication approved. You can return to the client.</p></body></html>")
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func writeCIBAForm(w http.ResponseWriter, authReqID, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	errHTML := ""
	if errMsg != "" {
		errHTML = "<p style=\"color:red\">" + htmlEscape(errMsg) + "</p>"
	}
	body := `<!DOCTYPE html><html><body>
<h1>Approve backchannel authentication</h1>
` + errHTML + `
<form method="POST" action="/ciba">
<label>Auth request id <input name="auth_req_id" value="` + htmlEscape(authReqID) + `" required></label>
<button type="submit">Approve</button>
</form>
</body></html>`
	_, _ = w.Write([]byte(body))
}

type cibaAuthenticationResponse struct {
	AuthReqID string `json:"auth_req_id"`
	ExpiresIn int64  `json:"expires_in"`
	Interval  int64  `json:"interval,omitempty"`
}

func cibaAuthenticationResponseJSON(r *oauth2.CIBAAuthenticationResponse) cibaAuthenticationResponse {
	return cibaAuthenticationResponse{
		AuthReqID: r.AuthReqID,
		ExpiresIn: r.ExpiresIn,
		Interval:  r.Interval,
	}
}
