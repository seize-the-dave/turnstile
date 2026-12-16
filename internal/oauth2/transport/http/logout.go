package http

import (
	"fmt"
	"net/http"
	"strings"

	"go-auth/internal/oauth2"
)

// handleLogout handles GET/POST /logout per OpenID Connect RP-Initiated Logout
// 1.0 section 2 (https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout)
// and OpenID Connect Front-Channel Logout 1.0 section 2
// (https://openid.net/specs/openid-connect-frontchannel-1_0.html#RPLogout).
//
// When relying parties with registered frontchannel_logout_uri values are
// active on the session, handleLogout returns an HTML page with hidden iframes
// targeting each RP before redirecting to post_logout_redirect_uri; otherwise
// it redirects directly or responds 200 OK with Cache-Control: no-store.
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
	clearOPBrowserStateCookie(w, r, inst.Issuer)
	if len(result.FrontChannelLogoutURLs) > 0 {
		writeFrontChannelLogoutPage(w, result.FrontChannelLogoutURLs, result.RedirectURI)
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

func writeFrontChannelLogoutPage(w http.ResponseWriter, urls []string, redirectURI string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Logged out</title>")
	if redirectURI != "" {
		fmt.Fprintf(&b, `<meta http-equiv="refresh" content="1;url=%s">`, htmlEscape(redirectURI))
		fmt.Fprintf(&b, `<script>setTimeout(function(){location.replace(%q)},1000);</script>`, redirectURI)
	}
	b.WriteString("</head><body><p>Logged out</p>")
	for _, u := range urls {
		fmt.Fprintf(&b, `<iframe src="%s" style="display:none" title="frontchannel logout"></iframe>`, htmlEscape(u))
	}
	if redirectURI != "" {
		fmt.Fprintf(&b, `<p><a href="%s">Continue</a></p>`, htmlEscape(redirectURI))
	}
	b.WriteString("</body></html>")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}
