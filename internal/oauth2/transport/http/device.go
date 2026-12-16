package http

import (
	"fmt"
	"html"
	"net/http"
	"strings"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
)

// handleDeviceAuthorization handles POST /device_authorization per RFC 8628
// section 3.1 (https://www.rfc-editor.org/rfc/rfc8628#section-3.1) and section
// 3.2 (https://www.rfc-editor.org/rfc/rfc8628#section-3.2), returning a JSON
// payload with device_code, user_code, verification_uri, expires_in, and
// interval with Cache-Control: no-store to prevent caching of device codes
// (paraphrase).
func (s *Server) handleDeviceAuthorization(w http.ResponseWriter, r *http.Request) {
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
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if inst.Device == nil {
		writeTokenError(w, oauth2.NewError(oauth2.ErrServerError, "device flow not configured"), false)
		return
	}
	resp, err := inst.Device.RequestDeviceAuthorization(
		r.Context(),
		params.Get("client_id"),
		params.Get("client_secret"),
		basicID,
		basicSecret,
		oauth2.ParseScope(params.Get("scope")),
		params["resource"],
	)
	if err != nil {
		invalidClient := oauth2.AsOAuthError(err).Code == oauth2.ErrInvalidClient
		writeTokenError(w, err, invalidClient)
		return
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = writeJSON(w, deviceAuthorizationResponseJSON(resp))
}

// handleDeviceVerification serves the user verification endpoint at
// GET/POST /device per RFC 8628 section 3.3
// (https://www.rfc-editor.org/rfc/rfc8628#section-3.3), allowing the resource
// owner to enter and approve a user_code. All user-supplied values are HTML-
// escaped before rendering to prevent reflected XSS.
func (s *Server) handleDeviceVerification(w http.ResponseWriter, r *http.Request) {
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if inst.Device == nil {
		http.Error(w, "device flow not configured", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		userCode := r.URL.Query().Get("user_code")
		writeDeviceForm(w, userCode, "")
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			writeDeviceForm(w, "", "invalid form")
			return
		}
		userCode := r.FormValue("user_code")
		if err := inst.Device.VerifyUserCode(r.Context(), userCode); err != nil {
			oe := oauth2.AsOAuthError(err)
			writeDeviceForm(w, userCode, oe.Description)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintln(w, "<!DOCTYPE html><html><body><p>Device authorized. You can return to your device.</p></body></html>")
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func writeDeviceForm(w http.ResponseWriter, userCode, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	userCode = htmlEscape(userCode)
	errHTML := ""
	if errMsg != "" {
		errHTML = "<p style=\"color:red\">" + htmlEscape(errMsg) + "</p>"
	}
	body := `<!DOCTYPE html><html><body>
<h1>Authorize device</h1>
` + errHTML + `
<form method="POST" action="/device">
<label>User code <input name="user_code" value="` + userCode + `" required></label>
<button type="submit">Approve</button>
</form>
</body></html>`
	_, _ = w.Write([]byte(body))
}

func htmlEscape(s string) string {
	return html.EscapeString(s)
}

type deviceAuthorizationResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval"`
}

func deviceAuthorizationResponseJSON(r *oauth2.DeviceAuthorizationResponse) deviceAuthorizationResponse {
	return deviceAuthorizationResponse{
		DeviceCode:              r.DeviceCode,
		UserCode:                r.UserCode,
		VerificationURI:         r.VerificationURI,
		VerificationURIComplete: r.VerificationURIComplete,
		ExpiresIn:               r.ExpiresIn,
		Interval:                r.Interval,
	}
}
