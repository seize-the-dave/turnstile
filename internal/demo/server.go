package demo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	demoapi "go-auth/internal/demo/api"
	"go-auth/internal/demo/oauth"
	"go-auth/internal/demo/session"
	"go-auth/internal/demo/web"
	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
	"go-auth/pkg/oauth2/bearer"
)

const sessionCookie = "demo_sid"

// Server is the combined OAuth 2.0 / OIDC playground client and protected
// resource server (see AGENTS.md). It proxies OAuth/OIDC flows to the
// authorization server, persists browser session state in an HttpOnly cookie
// backed by [session.Store], and validates JWT access tokens against the AS
// JWKS on /api/me and /api/step-up.
type Server struct {
	Config   Config
	Sessions *session.Store
	Logger   *slog.Logger

	meta     *oauth.Metadata
	as       *oauth.Client
	trace    *oauth.TracedRoundTripper
	jwks     *demoapi.JWKSProvider
	verifier *oauth2.KeySetJWTVerifier
}

// NewServer fetches OpenID Connect Discovery metadata
// (https://openid.net/specs/openid-connect-discovery-1_0.html) and public JWKS
// (RFC 7517, https://www.rfc-editor.org/rfc/rfc7517) from cfg.Issuer, redacts
// HTTP Basic credentials from captured UI traces, and wires the RFC 9068
// (https://www.rfc-editor.org/rfc/rfc9068) JWT access token verifier.
func NewServer(ctx context.Context, cfg Config, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	trace := &oauth.TracedRoundTripper{
		Redact: func(key, val string) string {
			if strings.EqualFold(key, "Authorization") && strings.HasPrefix(val, "Basic ") {
				return "Basic ***"
			}
			return val
		},
	}
	httpClient := &http.Client{
		Timeout:   30 * time.Second,
		Transport: trace,
	}
	meta, err := oauth.FetchOpenIDConfiguration(ctx, cfg.Issuer, httpClient)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	as := &oauth.Client{
		HTTP:     httpClient,
		ClientID: cfg.ClientID,
		Secret:   cfg.ClientSecret,
		Metadata: meta,
	}
	jwksProv := &demoapi.JWKSProvider{
		HTTP:   httpClient,
		URI:    meta.JWKSURI,
		Issuer: cfg.Issuer,
	}
	ks, err := jwksProv.Refresh(ctx)
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	jwtVerifier := &oauth2.KeySetJWTVerifier{
		Keys: ks,
		Validate: jwt.ValidateOptions{
			ExpectedIssuer: cfg.Issuer,
			Leeway:         time.Minute,
		},
	}
	return &Server{
		Config:   cfg,
		Sessions: session.NewStore(24 * time.Hour),
		Logger:   logger,
		meta:     meta,
		as:       as,
		trace:    trace,
		jwks:     jwksProv,
		verifier: jwtVerifier,
	}, nil
}

// Handler builds and returns the root [http.Handler] mounting embedded static
// UI assets, RFC 9728 protected resource metadata and Bearer-protected APIs
// via [demoapi.MountProtected], OAuth/OIDC callback and front-channel logout
// endpoints, and playground JSON proxy routes wrapped in trace middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	static, _ := fs.Sub(web.FS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /", s.handleIndex)

	metaURL, _ := oauth2.ProtectedResourceMetadataURL(s.Config.Resource, "")
	validator := &bearer.Validator{
		JWT:              s.verifier,
		Realm:            "demo-api",
		ResourceMetadata: metaURL,
		Clock:            oauth2.RealClock{},
	}
	demoapi.MountProtected(mux, demoapi.RoutesConfig{
		Issuer:           s.Config.Issuer,
		Resource:         s.Config.Resource,
		ResourceMetadata: metaURL,
		Validator:        validator,
		RequiredAudience: s.Config.Resource,
	})

	mux.HandleFunc("GET /callback", s.handleCallback)
	mux.HandleFunc("GET /logout", s.handleLogoutDone)
	mux.HandleFunc("GET /frontchannel-logout", s.handleFrontChannelLogout)

	mux.HandleFunc("GET /api/config", s.handleConfig)
	mux.HandleFunc("GET /api/session", s.handleSession)
	mux.HandleFunc("POST /api/auth/start", s.handleAuthStart)
	mux.HandleFunc("POST /api/token/refresh", s.handleRefresh)
	mux.HandleFunc("POST /api/token/revoke", s.handleRevoke)
	mux.HandleFunc("POST /api/userinfo", s.handleUserInfo)
	mux.HandleFunc("POST /api/introspect", s.handleIntrospect)
	mux.HandleFunc("GET /api/discovery", s.handleDiscovery)
	mux.HandleFunc("GET /api/jwks", s.handleJWKSView)
	mux.HandleFunc("GET /api/logout-url", s.handleLogoutURL)
	mux.HandleFunc("POST /api/client-credentials", s.handleClientCredentials)
	mux.HandleFunc("POST /api/device/start", s.handleDeviceStart)
	mux.HandleFunc("POST /api/device/poll", s.handleDevicePoll)
	mux.HandleFunc("POST /api/ciba/start", s.handleCIBAStart)
	mux.HandleFunc("POST /api/ciba/poll", s.handleCIBAPoll)
	mux.HandleFunc("POST /api/token-exchange", s.handleTokenExchange)
	mux.HandleFunc("POST /api/dcr", s.handleDCR)
	mux.HandleFunc("POST /api/proxy/me", s.handleProxyMe)
	mux.HandleFunc("POST /api/proxy/step-up", s.handleProxyStepUp)

	return s.traceMiddleware(mux)
}

type traceResponseWriter struct {
	http.ResponseWriter
	s      *Server
	header bool
}

func (tw *traceResponseWriter) WriteHeader(code int) {
	tw.flushTrace()
	tw.ResponseWriter.WriteHeader(code)
}

func (tw *traceResponseWriter) Write(b []byte) (int, error) {
	tw.flushTrace()
	return tw.ResponseWriter.Write(b)
}

func (tw *traceResponseWriter) flushTrace() {
	if tw.header || tw.s == nil || tw.s.trace == nil || tw.s.trace.Last == nil {
		return
	}
	b, err := json.Marshal(tw.s.trace.Last)
	if err == nil {
		tw.ResponseWriter.Header().Set("X-Demo-Trace", string(b))
	}
	tw.header = true
}

func (s *Server) traceMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tw := &traceResponseWriter{ResponseWriter: w, s: s}
		next.ServeHTTP(tw, r)
	})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	b, err := web.FS.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "missing ui", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(b)
}

func (s *Server) sessionID(r *http.Request) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return ""
	}
	return c.Value
}

func (s *Server) loadOrCreateSession(w http.ResponseWriter, r *http.Request) (*session.Data, string) {
	id := s.sessionID(r)
	if id != "" {
		if d, ok := s.Sessions.Get(id); ok {
			return d, id
		}
	}
	newID, err := session.NewID()
	if err != nil {
		return &session.Data{}, ""
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    newID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	return &session.Data{}, newID
}

func (s *Server) applyTokenResponse(d *session.Data, tr *oauth.TokenResponse) {
	if tr == nil {
		return
	}
	d.AccessToken = tr.AccessToken
	d.RefreshToken = tr.RefreshToken
	d.IDToken = tr.IDToken
	d.TokenType = tr.TokenType
	d.ExpiresIn = tr.ExpiresIn
	d.Scope = tr.Scope
	d.LastTokenResponse = tr.Raw
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) writeErr(w http.ResponseWriter, status int, msg string) {
	s.writeJSON(w, status, map[string]string{"error": msg})
}

// Handlers below

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]string{
		"issuer":    s.Config.Issuer,
		"client_id": s.Config.ClientID,
		"resource":  s.Config.Resource,
		"as_device": s.Config.DeviceClientID,
		"as_ciba":   s.Config.CIBAClientID,
	})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	d, _ := s.loadOrCreateSession(w, r)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  d.AccessToken,
		"refresh_token": d.RefreshToken,
		"id_token":      d.IDToken,
		"token_type":    d.TokenType,
		"scope":         d.Scope,
		"expires_in":    d.ExpiresIn,
	})
}

type authStartReq struct {
	Scope     string `json:"scope"`
	ACRValues string `json:"acr_values"`
	MaxAge    string `json:"max_age"`
	UsePAR    bool   `json:"use_par"`
}

func (s *Server) handleAuthStart(w http.ResponseWriter, r *http.Request) {
	var req authStartReq
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Scope == "" {
		req.Scope = "openid profile"
	}
	d, sid := s.loadOrCreateSession(w, r)
	verifier, _ := oauth.NewCodeVerifier()
	state, _ := oauth.NewState()
	nonce, _ := oauth.NewState()
	challenge := oauth.S256Challenge(verifier)
	d.CodeVerifier = verifier
	d.State = state
	d.Nonce = nonce
	d.ACRValues = req.ACRValues
	d.MaxAge = req.MaxAge
	d.Resource = s.Config.Resource
	d.UsePAR = req.UsePAR

	params := oauth.AuthorizeParams{
		ClientID:            s.Config.ClientID,
		RedirectURI:         s.Config.RedirectURI,
		Scope:               req.Scope,
		State:               state,
		Nonce:               nonce,
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		Resource:            s.Config.Resource,
		ACRValues:           req.ACRValues,
		MaxAge:              req.MaxAge,
	}

	var authorizeURL string
	if req.UsePAR && s.meta.PushedAuthorizationRequestEndpoint != "" {
		parForm := oauth.BuildPARForm(params)
		body, status, err := s.as.PushPAR(r.Context(), parForm)
		if err != nil || status != http.StatusCreated && status != http.StatusOK {
			s.writeErr(w, http.StatusBadGateway, fmt.Sprintf("par failed: %d %s", status, body))
			return
		}
		var parResp map[string]any
		_ = json.Unmarshal(body, &parResp)
		requestURI, _ := parResp["request_uri"].(string)
		params.RequestURI = requestURI
		params.RedirectURI = ""
		params.Scope = ""
		params.State = ""
		params.Nonce = ""
		params.CodeChallenge = ""
		authorizeURL, err = oauth.BuildAuthorizeURL(s.meta.AuthorizationEndpoint, params)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		var err error
		authorizeURL, err = oauth.BuildAuthorizeURL(s.meta.AuthorizationEndpoint, params)
		if err != nil {
			s.writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.Sessions.Put(sid, d)
	s.writeJSON(w, http.StatusOK, map[string]string{"authorize_url": authorizeURL})
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if errParam := q.Get("error"); errParam != "" {
		http.Error(w, "authorize error: "+errParam+" "+q.Get("error_description"), http.StatusBadRequest)
		return
	}
	code := q.Get("code")
	state := q.Get("state")
	d, sid := s.loadOrCreateSession(w, r)
	if d.State != "" && state != d.State {
		http.Error(w, "invalid state", http.StatusBadRequest)
		return
	}
	tr, _, status, err := s.as.ExchangeAuthorizationCode(r.Context(), s.Config.RedirectURI, code, d.CodeVerifier, s.Config.Resource)
	if err != nil {
		http.Error(w, fmt.Sprintf("token exchange failed (%d): %v", status, err), http.StatusBadGateway)
		return
	}
	s.applyTokenResponse(d, tr)
	s.Sessions.Put(sid, d)
	http.Redirect(w, r, "/?login=ok", http.StatusFound)
}

func (s *Server) handleLogoutDone(w http.ResponseWriter, r *http.Request) {
	d, sid := s.loadOrCreateSession(w, r)
	d.AccessToken = ""
	d.RefreshToken = ""
	d.IDToken = ""
	s.Sessions.Put(sid, d)
	http.Redirect(w, r, "/?logout=ok", http.StatusFound)
}

// handleFrontChannelLogout clears the playground session when the OP loads this URL in an iframe.
func (s *Server) handleFrontChannelLogout(w http.ResponseWriter, r *http.Request) {
	iss := strings.TrimSpace(r.URL.Query().Get("iss"))
	sidClaim := strings.TrimSpace(r.URL.Query().Get("sid"))
	if iss != "" && !strings.EqualFold(strings.TrimRight(iss, "/"), strings.TrimRight(s.Config.Issuer, "/")) {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "issuer mismatch", http.StatusBadRequest)
		return
	}
	d, sid := s.loadOrCreateSession(w, r)
	if sidClaim != "" || iss != "" {
		d.AccessToken = ""
		d.RefreshToken = ""
		d.IDToken = ""
		s.Sessions.Put(sid, d)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!DOCTYPE html><html><body>ok</body></html>"))
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	d, sid := s.loadOrCreateSession(w, r)
	if d.RefreshToken == "" {
		s.writeErr(w, http.StatusBadRequest, "no refresh token in session")
		return
	}
	tr, _, status, err := s.as.Refresh(r.Context(), d.RefreshToken, s.Config.Resource)
	if err != nil {
		s.writeErr(w, status, err.Error())
		return
	}
	s.applyTokenResponse(d, tr)
	s.Sessions.Put(sid, d)
	s.writeJSON(w, http.StatusOK, tr.Raw)
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	d, _ := s.loadOrCreateSession(w, r)
	if d.AccessToken == "" {
		s.writeErr(w, http.StatusBadRequest, "no access token")
		return
	}
	body, status, err := s.as.Revoke(r.Context(), d.AccessToken, "access_token")
	if err != nil {
		s.writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	s.writeJSON(w, status, map[string]any{"status": status, "body": string(body)})
}

func (s *Server) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	d, _ := s.loadOrCreateSession(w, r)
	if d.AccessToken == "" {
		s.writeErr(w, http.StatusBadRequest, "no access token")
		return
	}
	body, status, err := s.as.UserInfo(r.Context(), d.AccessToken)
	if err != nil {
		s.writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	var parsed any
	_ = json.Unmarshal(body, &parsed)
	s.writeJSON(w, status, parsed)
}

func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		JWT bool `json:"jwt"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	d, _ := s.loadOrCreateSession(w, r)
	tok := d.AccessToken
	if tok == "" {
		s.writeErr(w, http.StatusBadRequest, "no access token")
		return
	}
	body, status, err := s.as.Introspect(r.Context(), tok, req.JWT)
	if err != nil {
		s.writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	var parsed any
	if req.JWT {
		parsed = map[string]string{"jwt": string(body)}
	} else {
		_ = json.Unmarshal(body, &parsed)
	}
	s.writeJSON(w, status, parsed)
}

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, s.meta)
}

func (s *Server) handleJWKSView(w http.ResponseWriter, r *http.Request) {
	body, err := oauth.FetchJWKSRaw(r.Context(), s.meta.JWKSURI, s.as.HTTP)
	if err != nil {
		s.writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	var parsed any
	_ = json.Unmarshal(body, &parsed)
	s.writeJSON(w, http.StatusOK, parsed)
}

func (s *Server) handleLogoutURL(w http.ResponseWriter, r *http.Request) {
	d, _ := s.loadOrCreateSession(w, r)
	ep := s.meta.EndSessionEndpoint
	if ep == "" {
		ep = strings.TrimRight(s.Config.Issuer, "/") + "/logout"
	}
	u := oauth.LogoutURL(ep, d.IDToken, s.Config.PostLogoutRedirect, d.State)
	s.writeJSON(w, http.StatusOK, map[string]string{"url": u})
}

func (s *Server) handleClientCredentials(w http.ResponseWriter, r *http.Request) {
	tr, _, status, err := s.as.ClientCredentials(r.Context(), "openid profile", s.Config.Resource)
	if err != nil {
		s.writeErr(w, status, err.Error())
		return
	}
	d, sid := s.loadOrCreateSession(w, r)
	s.applyTokenResponse(d, tr)
	s.Sessions.Put(sid, d)
	s.writeJSON(w, http.StatusOK, tr.Raw)
}

func (s *Server) handleDeviceStart(w http.ResponseWriter, r *http.Request) {
	body, status, err := s.as.DeviceAuthorization(r.Context(), s.Config.DeviceClientID, "openid profile", s.Config.Resource)
	if err != nil {
		s.writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	var parsed map[string]any
	_ = json.Unmarshal(body, &parsed)
	d, sid := s.loadOrCreateSession(w, r)
	d.LastDevice = parsed
	s.Sessions.Put(sid, d)
	s.writeJSON(w, status, parsed)
}

func (s *Server) handleDevicePoll(w http.ResponseWriter, r *http.Request) {
	d, sid := s.loadOrCreateSession(w, r)
	deviceCode, _ := d.LastDevice["device_code"].(string)
	if deviceCode == "" {
		s.writeErr(w, http.StatusBadRequest, "start device flow first")
		return
	}
	tr, body, status, err := s.as.DeviceToken(r.Context(), s.Config.DeviceClientID, deviceCode)
	if err != nil {
		s.writeJSON(w, status, map[string]any{"error": err.Error(), "body": string(body)})
		return
	}
	s.applyTokenResponse(d, tr)
	s.Sessions.Put(sid, d)
	s.writeJSON(w, status, tr.Raw)
}

func (s *Server) handleCIBAStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LoginHint string `json:"login_hint"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.LoginHint == "" {
		req.LoginHint = "demo-user"
	}
	body, status, err := s.as.CIBAAuthorize(r.Context(), s.Config.CIBAClientID, s.Config.CIBAClientSecret, req.LoginHint, "openid profile", s.Config.Resource)
	if err != nil {
		s.writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	var parsed map[string]any
	_ = json.Unmarshal(body, &parsed)
	d, sid := s.loadOrCreateSession(w, r)
	d.LastCIBA = parsed
	s.Sessions.Put(sid, d)
	s.writeJSON(w, status, parsed)
}

func (s *Server) handleCIBAPoll(w http.ResponseWriter, r *http.Request) {
	d, sid := s.loadOrCreateSession(w, r)
	authReqID, _ := d.LastCIBA["auth_req_id"].(string)
	if authReqID == "" {
		s.writeErr(w, http.StatusBadRequest, "start CIBA first")
		return
	}
	tr, body, status, err := s.as.CIBAToken(r.Context(), s.Config.CIBAClientID, s.Config.CIBAClientSecret, authReqID)
	if err != nil {
		s.writeJSON(w, status, map[string]any{"error": err.Error(), "body": string(body)})
		return
	}
	s.applyTokenResponse(d, tr)
	s.Sessions.Put(sid, d)
	s.writeJSON(w, status, tr.Raw)
}

func (s *Server) handleTokenExchange(w http.ResponseWriter, r *http.Request) {
	d, sid := s.loadOrCreateSession(w, r)
	if d.AccessToken == "" {
		s.writeErr(w, http.StatusBadRequest, "no access token in session")
		return
	}
	tr, _, status, err := s.as.TokenExchange(r.Context(), d.AccessToken, "urn:ietf:params:oauth:token-type:access_token", "openid", s.Config.Resource)
	if err != nil {
		s.writeErr(w, status, err.Error())
		return
	}
	s.applyTokenResponse(d, tr)
	s.Sessions.Put(sid, d)
	s.writeJSON(w, http.StatusOK, tr.Raw)
}

func (s *Server) handleDCR(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, status, err := s.as.RegisterDCR(r.Context(), body, "")
	if err != nil {
		s.writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	var parsed any
	_ = json.Unmarshal(resp, &parsed)
	s.writeJSON(w, status, parsed)
}

func (s *Server) handleProxyMe(w http.ResponseWriter, r *http.Request) {
	d, _ := s.loadOrCreateSession(w, r)
	if d.AccessToken == "" {
		s.writeErr(w, http.StatusBadRequest, "no access token")
		return
	}
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, s.Config.PublicBaseURL+"/api/me", nil)
	req.Header.Set("Authorization", "Bearer "+d.AccessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var parsed any
	_ = json.Unmarshal(b, &parsed)
	if parsed == nil {
		parsed = map[string]string{"raw": string(b)}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_ = json.NewEncoder(w).Encode(parsed)
}

func (s *Server) handleProxyStepUp(w http.ResponseWriter, r *http.Request) {
	d, _ := s.loadOrCreateSession(w, r)
	if d.AccessToken == "" {
		s.writeErr(w, http.StatusBadRequest, "no access token")
		return
	}
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, s.Config.PublicBaseURL+"/api/step-up", nil)
	req.Header.Set("Authorization", "Bearer "+d.AccessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	var parsed any
	_ = json.Unmarshal(b, &parsed)
	if parsed == nil {
		parsed = map[string]string{"raw": string(b), "www_authenticate": resp.Header.Get("WWW-Authenticate")}
	}
	_ = json.NewEncoder(w).Encode(parsed)
}
