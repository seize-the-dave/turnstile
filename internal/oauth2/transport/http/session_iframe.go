package http

import (
	"net/http"
	"strings"

	"go-auth/internal/oauth2"
)

// checkSessionIframeHTML is the self-contained OP iframe served at
// GET /check_session_iframe per OpenID Connect Session Management 1.0 section
// 4.2 (https://openid.net/specs/openid-connect-session-1_0.html#OPiframe).
//
// It listens for postMessage events formatted as "<client_id> <session_state>",
// reads the op_browser_state cookie from document.cookie, recomputes the
// SHA-256 session_state hash using e.origin, and replies "unchanged",
// "changed", or "error" to e.source at e.origin.
const checkSessionIframeHTML = `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>OP Check Session Iframe</title></head>
<body>
<script>
(function () {
  var COOKIE_NAME = "` + oauth2.OPBrowserStateCookieName + `";

  function readCookie(name) {
    var prefix = name + "=";
    var parts = (document.cookie || "").split(";");
    for (var i = 0; i < parts.length; i++) {
      var c = parts[i].trim();
      if (c.indexOf(prefix) === 0) {
        return decodeURIComponent(c.substring(prefix.length));
      }
    }
    return "";
  }

  function hex(buffer) {
    var bytes = new Uint8Array(buffer);
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      out += h.length === 1 ? "0" + h : h;
    }
    return out;
  }

  function sha256Hex(text) {
    var data = new TextEncoder().encode(text);
    return crypto.subtle.digest("SHA-256", data).then(hex);
  }

  window.addEventListener("message", function (e) {
    if (!e || !e.source || typeof e.data !== "string") {
      return;
    }
    var parts = e.data.split(" ");
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
      e.source.postMessage("error", e.origin);
      return;
    }
    var clientId = parts[0];
    var sessionState = parts[1];
    var ssParts = sessionState.split(".");
    if (ssParts.length !== 2 || !ssParts[0] || !ssParts[1]) {
      e.source.postMessage("error", e.origin);
      return;
    }
    var salt = ssParts[1];
    var opbs = readCookie(COOKIE_NAME);
    sha256Hex(clientId + " " + e.origin + " " + opbs + " " + salt)
      .then(function (digest) {
        var computed = digest + "." + salt;
        e.source.postMessage(computed === sessionState ? "unchanged" : "changed", e.origin);
      })
      .catch(function () {
        e.source.postMessage("error", e.origin);
      });
  }, false);
})();
</script>
</body>
</html>
`

// handleCheckSessionIframe serves the OpenID Connect Session Management 1.0
// section 4.2 OP iframe (https://openid.net/specs/openid-connect-session-1_0.html#OPiframe).
//
// Intentionally omits X-Frame-Options so Relying Parties can embed this page in
// a hidden iframe for postMessage session polling. Note: modern browsers with
// third-party cookie blocking or storage partitioning (e.g. Safari ITP, Firefox
// ETP, Chrome third-party cookie deprecation) may prevent document.cookie from
// reading the OP cookie in cross-site iframes (see ARCHITECTURE.md).
func (s *Server) handleCheckSessionIframe(w http.ResponseWriter, r *http.Request) {
	if _, ok := IssuerInstanceFromContext(r.Context()); !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(checkSessionIframeHTML))
}

func setOPBrowserStateCookie(w http.ResponseWriter, r *http.Request, issuer, value string) {
	secure := r.TLS != nil || strings.HasPrefix(strings.ToLower(issuer), "https://")
	sameSite := http.SameSiteLaxMode
	if secure {
		// Cross-site RP iframes require SameSite=None; Secure where third-party
		// cookies are still permitted.
		sameSite = http.SameSiteNoneMode
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oauth2.OPBrowserStateCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: false, // Must be readable by check_session_iframe JS (OIDC Session Management 1.0 §4.2).
		Secure:   secure,
		SameSite: sameSite,
	})
}

func clearOPBrowserStateCookie(w http.ResponseWriter, r *http.Request, issuer string) {
	secure := r.TLS != nil || strings.HasPrefix(strings.ToLower(issuer), "https://")
	sameSite := http.SameSiteLaxMode
	if secure {
		sameSite = http.SameSiteNoneMode
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oauth2.OPBrowserStateCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: false,
		Secure:   secure,
		SameSite: sameSite,
	})
}
