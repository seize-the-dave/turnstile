// Package api implements the protected resource server bundled with the
// Turnstile demo playground, validating JWT access tokens via AS JWKS and
// serving RFC 9728 metadata and RFC 9470 step-up challenges.
//
// Standards implemented:
//   - RFC 6750: OAuth 2.0 Bearer Token Usage
//     (https://www.rfc-editor.org/rfc/rfc6750)
//   - RFC 7517: JSON Web Key (JWK) (https://www.rfc-editor.org/rfc/rfc7517)
//   - RFC 8707: Resource Indicators (https://www.rfc-editor.org/rfc/rfc8707) —
//     exact audience validation on /api/me
//   - RFC 9068: JWT Profile for OAuth 2.0 Access Tokens
//     (https://www.rfc-editor.org/rfc/rfc9068)
//   - RFC 9470: OAuth 2.0 Step Up Authentication Challenge Protocol
//     (https://www.rfc-editor.org/rfc/rfc9470) — /api/step-up
//   - RFC 9728: OAuth 2.0 Protected Resource Metadata
//     (https://www.rfc-editor.org/rfc/rfc9728) — /.well-known/oauth-protected-resource
//
// See AGENTS.md and ARCHITECTURE.md for demo resource server conventions.
package api

import (
	"encoding/json"
	"net/http"
	"strings"

	demooauth "go-auth/internal/demo/oauth"
	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
	"go-auth/pkg/oauth2/bearer"
)

// RoutesConfig configures the demo protected resource server mounted by
// [MountProtected], including the RFC 8707 RequiredAudience, RFC 9728
// ResourceMetadata URL, and RFC 6750 [*bearer.Validator].
type RoutesConfig struct {
	Issuer           string
	Resource         string
	ResourceMetadata string
	Validator        *bearer.Validator
	RequiredAudience string
}

// MountProtected registers the RFC 9728 protected resource metadata endpoint
// (GET /.well-known/oauth-protected-resource,
// https://www.rfc-editor.org/rfc/rfc9728#section-3), the Bearer-protected
// GET /api/me endpoint (enforcing RFC 8707 audience matching), and the
// GET /api/step-up endpoint (issuing RFC 9470 section 3
// insufficient_user_authentication challenges,
// https://www.rfc-editor.org/rfc/rfc9470#section-3, when acr is below silver).
func MountProtected(mux *http.ServeMux, cfg RoutesConfig) {
	metaURL := cfg.ResourceMetadata
	if metaURL == "" && cfg.Resource != "" {
		u, err := oauth2.ProtectedResourceMetadataURL(cfg.Resource, "")
		if err == nil {
			metaURL = u
		}
	}
	as := []string{}
	if cfg.Issuer != "" {
		as = []string{cfg.Issuer}
	}
	doc, err := oauth2.BuildProtectedResourceMetadata(oauth2.ProtectedResourceMetadataOptions{
		Resource:              cfg.Resource,
		AuthorizationServers:  as,
		ScopesSupported:       []string{"openid", "profile", "email"},
		ResourceName:          "Turnstile demo API",
		ResourceDocumentation: "Demo resource server bundled with cmd/demo",
		WithDefaults:          true,
	})
	if err != nil {
		doc = oauth2.ProtectedResourceMetadata{Resource: cfg.Resource}
	}

	mux.HandleFunc("GET /.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})

	v := cfg.Validator
	if v == nil {
		v = &bearer.Validator{Realm: "demo-api"}
	}
	if v.ResourceMetadata == "" {
		v.ResourceMetadata = metaURL
	}

	mux.Handle("GET /api/me", v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, _ := bearer.ResultFromContext(r.Context())
		if cfg.RequiredAudience != "" && !demooauth.AudienceContains(res.Aud, cfg.RequiredAudience) {
			be := &bearer.Error{
				Code:        bearer.ErrInvalidToken,
				Description: "audience does not match required resource",
				Realm:       v.Realm,
			}
			bearer.WriteUnauthorized(w, be)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":       res.Sub,
			"client_id": res.ClientID,
			"scope":     res.Scope,
			"aud":       res.Aud,
			"acr":       res.ACR,
			"auth_time": res.AuthTime,
			"active":    res.Active,
		})
	})))

	mux.Handle("GET /api/step-up", v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, _ := bearer.ResultFromContext(r.Context())
		if !stepUpSatisfied(res.ACR) {
			maxAge := 300
			ch := bearer.StepUpChallenge(v.Realm, "stronger authentication is required", oauth2.ACRGold, &maxAge)
			ch.ResourceMetadata = v.ResourceMetadata
			bearer.WriteUnauthorized(w, ch)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status": "ok",
			"acr":    res.ACR,
			"sub":    res.Sub,
		})
	})))
}

func stepUpSatisfied(acr string) bool {
	acr = strings.TrimSpace(acr)
	switch acr {
	case oauth2.ACRSilver, oauth2.ACRGold:
		return true
	default:
		return false
	}
}

// ClaimsSummary returns a shallow map of RFC 7519 registered (iss, sub, aud,
// exp, https://www.rfc-editor.org/rfc/rfc7519#section-4.1) and private JWT
// claims for playground debugging output, or nil if tok is nil.
func ClaimsSummary(tok *jwt.Token) map[string]any {
	if tok == nil {
		return nil
	}
	out := map[string]any{
		"iss": tok.Claims.Issuer,
		"sub": tok.Claims.Subject,
		"aud": tok.Claims.Audience,
	}
	if tok.Claims.ExpiresAt != nil {
		out["exp"] = tok.Claims.ExpiresAt.Unix()
	}
	if tok.Claims.Private != nil {
		for k, v := range tok.Claims.Private {
			out[k] = v
		}
	}
	return out
}
