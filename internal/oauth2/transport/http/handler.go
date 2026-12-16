// Package http implements the HTTP transport layer for the OAuth 2.0 and
// OpenID Connect authorization server, routing requests by allowlisted Host
// header to per-issuer service instances.
//
// Standards implemented across this package:
//   - RFC 6749: The OAuth 2.0 Authorization Framework
//     (https://www.rfc-editor.org/rfc/rfc6749) — /authorize, /token
//   - RFC 6750: OAuth 2.0 Bearer Token Usage
//     (https://www.rfc-editor.org/rfc/rfc6750) — /userinfo, /register/{client_id}
//   - RFC 7009: OAuth 2.0 Token Revocation
//     (https://www.rfc-editor.org/rfc/rfc7009) — /revoke
//   - RFC 7517: JSON Web Key (JWK)
//     (https://www.rfc-editor.org/rfc/rfc7517) — /.well-known/jwks.json
//   - RFC 7591: OAuth 2.0 Dynamic Client Registration Protocol
//     (https://www.rfc-editor.org/rfc/rfc7591) — POST /register
//   - RFC 7592: OAuth 2.0 Dynamic Client Registration Management Protocol
//     (https://www.rfc-editor.org/rfc/rfc7592) — GET/PUT/DELETE /register/{client_id}
//   - RFC 7662: OAuth 2.0 Token Introspection
//     (https://www.rfc-editor.org/rfc/rfc7662) — /introspect
//   - RFC 8414: OAuth 2.0 Authorization Server Metadata
//     (https://www.rfc-editor.org/rfc/rfc8414) — /.well-known/oauth-authorization-server
//   - RFC 8628: OAuth 2.0 Device Authorization Grant
//     (https://www.rfc-editor.org/rfc/rfc8628) — /device_authorization, /device
//   - RFC 8705: OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens
//     (https://www.rfc-editor.org/rfc/rfc8705)
//   - RFC 8707: Resource Indicators for OAuth 2.0
//     (https://www.rfc-editor.org/rfc/rfc8707)
//   - RFC 9101: JWT-Secured Authorization Request (JAR)
//     (https://www.rfc-editor.org/rfc/rfc9101)
//   - RFC 9126: OAuth 2.0 Pushed Authorization Requests (PAR)
//     (https://www.rfc-editor.org/rfc/rfc9126) — /par
//   - RFC 9207: OAuth 2.0 Authorization Server Issuer Identification
//     (https://www.rfc-editor.org/rfc/rfc9207) — iss on authorize redirects
//   - RFC 9396: OAuth 2.0 Rich Authorization Requests (RAR)
//     (https://www.rfc-editor.org/rfc/rfc9396)
//   - RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP)
//     (https://www.rfc-editor.org/rfc/rfc9449)
//   - RFC 9470: OAuth 2.0 Step Up Authentication Challenge Protocol
//     (https://www.rfc-editor.org/rfc/rfc9470)
//   - RFC 9701: JWT Response for OAuth Token Introspection
//     (https://www.rfc-editor.org/rfc/rfc9701)
//   - RFC 9728: OAuth 2.0 Protected Resource Metadata
//     (https://www.rfc-editor.org/rfc/rfc9728) — /.well-known/oauth-protected-resource
//   - OpenID Connect Core 1.0 (https://openid.net/specs/openid-connect-core-1_0.html)
//   - OpenID Connect Discovery 1.0 (https://openid.net/specs/openid-connect-discovery-1_0.html)
//   - OpenID Connect RP-Initiated Logout 1.0 (https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
//   - OpenID Connect Front-Channel Logout 1.0 (https://openid.net/specs/openid-connect-frontchannel-1_0.html)
//   - OpenID Connect CIBA Core 1.0 (https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html)
//
// See ARCHITECTURE.md for the full endpoint-to-RFC mapping and threat model.
package http

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/issuer"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/telemetry"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

const maxBodyBytes = 1 << 20

// Server wires all OAuth 2.0 and OpenID Connect HTTP endpoints onto a single
// net/http handler backed by a multi-issuer [issuer.Registry].
//
// Each OAuth/OIDC request is routed by its HTTP Host header to an allowlisted
// issuer instance; health and readiness probes bypass issuer routing (see
// ARCHITECTURE.md "Multi-issuer (hostname routing)"). Server is safe for
// concurrent use once Handler is serving traffic.
type Server struct {
	Registry   *issuer.Registry
	Logger     *slog.Logger
	Inst       *telemetry.Instrumentation
	Middleware []func(http.Handler) http.Handler
}

// Handler builds and returns the root [http.Handler] with all OAuth 2.0 / OIDC
// routes, per-request body limits, issuer allowlist middleware, user-supplied
// Middleware, and OpenTelemetry HTTP instrumentation (otelhttp).
//
// Health endpoints (/health, /ready) intentionally bypass Host allowlist
// routing so orchestrator liveness/readiness probes succeed on pod IPs.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", handleHealth)
	mux.HandleFunc("GET /ready", handleReady)
	mux.Handle("GET /authorize", s.wrap(s.withIssuer(s.handleAuthorize)))
	mux.Handle("POST /authorize", s.wrap(s.withIssuer(s.handleAuthorize)))
	mux.Handle("POST /token", s.wrap(s.withIssuer(s.handleToken)))
	mux.Handle("POST /revoke", s.wrap(s.withIssuer(s.handleRevoke)))
	mux.Handle("POST /introspect", s.wrap(s.withIssuer(s.handleIntrospect)))
	mux.Handle("GET /.well-known/oauth-authorization-server", s.wrap(s.withIssuer(s.handleAuthorizationServerMetadata)))
	mux.Handle("GET /.well-known/jwks.json", s.wrap(s.withIssuer(s.handleJWKS)))
	mux.Handle("GET /.well-known/oauth-protected-resource", s.wrap(s.withIssuer(s.handleProtectedResourceMetadata)))
	mux.Handle("GET /.well-known/oauth-protected-resource/{path...}", s.wrap(s.withIssuer(s.handleProtectedResourceMetadata)))
	mux.Handle("POST /device_authorization", s.wrap(s.withIssuer(s.handleDeviceAuthorization)))
	mux.Handle("GET /device", s.wrap(s.withIssuer(s.handleDeviceVerification)))
	mux.Handle("POST /device", s.wrap(s.withIssuer(s.handleDeviceVerification)))
	mux.Handle("POST /bc_authorize", s.wrap(s.withIssuer(s.handleBackchannelAuthentication)))
	mux.Handle("GET /ciba", s.wrap(s.withIssuer(s.handleCIBAVerification)))
	mux.Handle("POST /ciba", s.wrap(s.withIssuer(s.handleCIBAVerification)))
	mux.Handle("POST /par", s.wrap(s.withIssuer(s.handlePAR)))
	mux.Handle("POST /register", s.wrap(s.withIssuer(s.handleRegister)))
	mux.Handle("GET /register/{client_id}", s.wrap(s.withIssuer(s.handleRegisterClient)))
	mux.Handle("PUT /register/{client_id}", s.wrap(s.withIssuer(s.handleRegisterClient)))
	mux.Handle("DELETE /register/{client_id}", s.wrap(s.withIssuer(s.handleRegisterClient)))
	mux.Handle("GET /userinfo", s.wrap(s.withIssuer(s.handleUserInfo)))
	mux.Handle("POST /userinfo", s.wrap(s.withIssuer(s.handleUserInfo)))
	mux.Handle("GET /logout", s.wrap(s.withIssuer(s.handleLogout)))
	mux.Handle("POST /logout", s.wrap(s.withIssuer(s.handleLogout)))
	mux.Handle("GET /check_session_iframe", s.wrap(s.withIssuer(s.handleCheckSessionIframe)))
	mux.Handle("GET /.well-known/openid-configuration", s.wrap(s.withIssuer(s.handleOpenIDConfiguration)))

	h := http.Handler(mux)
	for i := len(s.Middleware) - 1; i >= 0; i-- {
		h = s.Middleware[i](h)
	}
	return otelhttp.NewHandler(h, "oauth2")
}

// withIssuer enforces hostname-based multi-issuer routing by resolving r.Host
// against the configured allowlist (ARCHITECTURE.md "Multi-issuer (hostname
// routing)"). Requests for unknown or spoofed Host values receive 404 Not Found
// so attackers cannot poison discovery URLs or cross-tenant issuer resolution.
func (s *Server) withIssuer(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		inst, ok := s.Registry.ByHost(r.Host)
		if !ok {
			http.NotFound(w, r)
			return
		}
		next(w, r.WithContext(WithIssuerInstance(r.Context(), inst)))
	}
}

func (s *Server) wrap(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		next(w, r)
		if s.Inst != nil {
			s.Inst.RecordRequestLatency(r.Context(), r.URL.Path, time.Since(start).Seconds())
		}
	})
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func handleReady(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	params, err := parseFormRequest(r)
	if err != nil {
		s.writeAuthorizeError(w, r, nil, oauth2.AsOAuthError(err))
		return
	}
	req := oauth2.AuthorizeRequest{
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
	}
	if maxAge, set, errMax := oauth2.ParseMaxAge(params.Get("max_age")); errMax != nil {
		s.writeAuthorizeError(w, r, &req, oauth2.AsOAuthError(errMax))
		return
	} else if set {
		req.MaxAge = maxAge
		req.MaxAgeSet = true
	}
	if raw := params.Get("authorization_details"); raw != "" {
		details, errDetails := oauth2.ParseAuthorizationDetails(raw)
		if errDetails != nil {
			s.writeAuthorizeError(w, r, &req, oauth2.AsOAuthError(errDetails))
			return
		}
		req.AuthorizationDetails = details
	}

	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	result, err := inst.Authorize.Authorize(r.Context(), req)
	if err != nil {
		s.writeAuthorizeError(w, r, &req, oauth2.AsOAuthError(err))
		return
	}

	if result.SessionID != "" {
		setOPBrowserStateCookie(w, r, inst.Issuer, result.SessionID)
	}

	redirect, err := buildAuthorizeRedirect(req.RedirectURI, result.Code, result.State, "", "", inst.Issuer, result.SessionState)
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, redirect, http.StatusFound)
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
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
	req := oauth2.TokenRequest{
		GrantType:           oauth2.GrantType(params.Get("grant_type")),
		Code:                params.Get("code"),
		RedirectURI:         params.Get("redirect_uri"),
		RefreshToken:        params.Get("refresh_token"),
		Scope:               oauth2.ParseScope(params.Get("scope")),
		ClientID:            params.Get("client_id"),
		ClientSecret:        params.Get("client_secret"),
		CodeVerifier:        params.Get("code_verifier"),
		DeviceCode:          params.Get("device_code"),
		AuthReqID:           params.Get("auth_req_id"),
		Resources:           params["resource"],
		ClientAssertion:     params.Get("client_assertion"),
		ClientAssertionType: params.Get("client_assertion_type"),
		Assertion:           params.Get("assertion"),
		SubjectToken:        params.Get("subject_token"),
		SubjectTokenType:    params.Get("subject_token_type"),
		ActorToken:          params.Get("actor_token"),
		ActorTokenType:      params.Get("actor_token_type"),
		RequestedTokenType:  params.Get("requested_token_type"),
		Audiences:           params["audience"],
	}
	if raw := params.Get("authorization_details"); raw != "" {
		details, errDetails := oauth2.ParseAuthorizationDetails(raw)
		if errDetails != nil {
			writeTokenError(w, errDetails, false)
			return
		}
		req.AuthorizationDetails = details
	}
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if proofHdr := r.Header.Get(oauth2.HeaderDPoP); proofHdr != "" {
		proof, errProof := oauth2.ValidateDPoPProof(proofHdr, oauth2.DPoPValidateOptions{
			Method:      r.Method,
			HTU:         tokenEndpointHTU(inst.Issuer),
			ReplayStore: inst.DPoPReplay,
		})
		if errProof != nil {
			writeTokenError(w, errProof, false)
			return
		}
		req.DPoP = proof
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		req.ClientCertificate = r.TLS.PeerCertificates[0]
	}

	resp, err := inst.Token.Token(r.Context(), req, basicID, basicSecret)
	if err != nil {
		invalidClient := oauth2.AsOAuthError(err).Code == oauth2.ErrInvalidClient
		writeTokenError(w, err, invalidClient)
		return
	}

	// RFC 6749 section 5.1 (https://www.rfc-editor.org/rfc/rfc6749#section-5.1):
	//
	//	"The authorization server MUST include the HTTP "Cache-Control"
	//	response header field [RFC2616] with a value of "no-store" in any
	//	response containing tokens, credentials, or other sensitive
	//	information, as well as the "Pragma" response header field [RFC2616]
	//	with a value of "no-cache"."
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	_ = writeJSON(w, tokenResponseJSON(resp))
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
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
	req := oauth2.RevokeRequest{
		Token:         params.Get("token"),
		TokenTypeHint: oauth2.TokenTypeHint(params.Get("token_type_hint")),
		ClientID:      params.Get("client_id"),
		ClientSecret:  params.Get("client_secret"),
	}
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := inst.Token.Revoke(r.Context(), req, basicID, basicSecret); err != nil {
		invalidClient := oauth2.AsOAuthError(err).Code == oauth2.ErrInvalidClient
		writeTokenError(w, err, invalidClient)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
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
	req := oauth2.IntrospectRequest{
		Token:         params.Get("token"),
		TokenTypeHint: oauth2.TokenTypeHint(params.Get("token_type_hint")),
		ClientID:      params.Get("client_id"),
		ClientSecret:  params.Get("client_secret"),
	}
	inst, ok := IssuerInstanceFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	result, err := inst.Token.Introspect(r.Context(), req, basicID, basicSecret)
	if err != nil {
		invalidClient := oauth2.AsOAuthError(err).Code == oauth2.ErrInvalidClient
		writeTokenError(w, err, invalidClient)
		return
	}

	// Prevent caching of sensitive token metadata per RFC 6749 section 5.1
	// (https://www.rfc-editor.org/rfc/rfc6749#section-5.1) and RFC 7662.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	// RFC 9701 section 4 (https://www.rfc-editor.org/rfc/rfc9701#section-4):
	//
	//	"An RS requests a JWT introspection response by sending an
	//	introspection request with an Accept HTTP header field set to
	//	"application/token-introspection+jwt"."
	//
	// RFC 9701 section 5 (https://www.rfc-editor.org/rfc/rfc9701#section-5):
	//
	//	"The introspection endpoint responds with a JWT, setting the Content-
	//	Type HTTP header field to "application/token-introspection+jwt" and
	//	the JWT typ ("type") header parameter to "token-introspection+jwt"."
	if wantsJWTIntrospectionResponse(r.Header.Get("Accept")) {
		clientID := basicID
		if clientID == "" {
			clientID = req.ClientID
		}
		compact, errSign := oauth2.SignTokenIntrospectionJWT(
			inst.Keys,
			inst.Issuer,
			clientID,
			inst.Token.Clock.Now(),
			result,
		)
		if errSign != nil {
			writeTokenError(w, oauth2.NewError(oauth2.ErrServerError, "failed to sign introspection JWT"), false)
			return
		}
		w.Header().Set("Content-Type", oauth2.MediaTypeTokenIntrospectionJWT)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(compact))
		return
	}

	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	_ = writeJSON(w, introspectionResponseJSON(result))
}

func wantsJWTIntrospectionResponse(accept string) bool {
	return strings.Contains(strings.ToLower(accept), oauth2.MediaTypeTokenIntrospectionJWT)
}

func parseFormRequest(r *http.Request) (url.Values, error) {
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("invalid form: %w", err)
	}
	for key, vals := range r.Form {
		// RFC 8707 section 2 (https://www.rfc-editor.org/rfc/rfc8707#section-2)
		// allows multiple resource parameters in a single request (paraphrase).
		if key == "resource" {
			continue
		}
		// RFC 6749 sections 3.1 and 3.2 (https://www.rfc-editor.org/rfc/rfc6749#section-3.1):
		//
		//	"Request and response parameters MUST NOT be included more than once."
		if len(vals) > 1 {
			return nil, fmt.Errorf("duplicate parameter: %s", key)
		}
	}
	return r.Form, nil
}

func (s *Server) writeAuthorizeError(w http.ResponseWriter, r *http.Request, req *oauth2.AuthorizeRequest, oe *oauth2.Error) {
	state := ""
	redirectURI := ""
	if req != nil {
		state = req.State
		redirectURI = req.RedirectURI
	}
	inst, _ := IssuerInstanceFromContext(r.Context())
	issuerURL := ""
	if inst != nil {
		issuerURL = inst.Issuer
	}
	if req != nil && inst != nil && authorizeMayRedirect(r.Context(), inst.Authorize.Clients, req, oe) {
		loc, errBuild := buildAuthorizeRedirect(redirectURI, "", state, string(oe.Code), oe.Description, issuerURL, "")
		if errBuild == nil {
			http.Redirect(w, r, loc, http.StatusFound)
			return
		}
	}
	http.Error(w, oe.Error(), oe.HTTPStatus())
}

// authorizeMayRedirect reports whether an authorization error may be returned
// via HTTP 302 redirect to req.RedirectURI rather than displayed directly.
//
// RFC 6749 section 4.1.2.1 (https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1):
//
//	"If the request fails due to a missing, invalid, or mismatching
//	redirection URI, or if the client identifier is missing or invalid,
//	the authorization server SHOULD inform the resource owner of the
//	error and MUST NOT automatically redirect the user-agent to the
//	invalid redirection URI."
func authorizeMayRedirect(ctx context.Context, clients oauth2.ClientStore, req *oauth2.AuthorizeRequest, oe *oauth2.Error) bool {
	if req.RedirectURI == "" || req.ClientID == "" {
		return false
	}
	client, err := clients.GetClient(ctx, req.ClientID)
	if err != nil || !client.AllowsRedirectURI(req.RedirectURI) {
		return false
	}
	switch oe.Code {
	case oauth2.ErrAccessDenied, oauth2.ErrInvalidScope, oauth2.ErrInvalidTarget, oauth2.ErrUnsupportedResponseType,
		oauth2.ErrUnauthorizedClient, oauth2.ErrServerError, oauth2.ErrTemporarilyUnavailable:
		return true
	default:
		return false
	}
}

// buildAuthorizeRedirect builds the client redirect Location per RFC 6749
// section 4.1.2 (https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2) and
// includes the iss parameter per RFC 9207 section 2
// (https://www.rfc-editor.org/rfc/rfc9207#section-2) when issuer is non-empty
// to mitigate mix-up attacks:
//
//	"In authorization responses to the client, including error responses,
//	an authorization server supporting this specification MUST indicate
//	its identity by including the iss parameter in the response."
func buildAuthorizeRedirect(base, code, state, errCode, errDesc, issuer, sessionState string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if code != "" {
		q.Set("code", code)
	}
	if errCode != "" {
		q.Set("error", errCode)
	}
	if errDesc != "" {
		q.Set("error_description", errDesc)
	}
	if state != "" {
		q.Set("state", state)
	}
	if issuer != "" {
		q.Set("iss", issuer)
	}
	if sessionState != "" {
		q.Set("session_state", sessionState)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func tokenEndpointHTU(issuer string) string {
	base := strings.TrimRight(issuer, "/")
	return base + "/token"
}

// LogHTTPSWarning emits a structured warning when the authorization server is
// running without TLS termination.
//
// RFC 6749 section 3.1 (https://www.rfc-editor.org/rfc/rfc6749#section-3.1)
// and section 3.2 (https://www.rfc-editor.org/rfc/rfc6749#section-3.2) require
// TLS for authorization and token endpoints in production (see ARCHITECTURE.md
// "Deployment guidance").
func LogHTTPSWarning(ctx context.Context, logger *slog.Logger, tls bool) {
	if !tls && logger != nil {
		logger.WarnContext(ctx, "server running without TLS; use TLS in production")
	}
}
