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

// RoutesConfig wires the demo resource server.
type RoutesConfig struct {
	Issuer           string
	Resource         string
	ResourceMetadata string
	Validator        *bearer.Validator
	RequiredAudience string
}

// MountProtected registers RFC 9728 metadata and /api/* routes on mux.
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
		Resource:             cfg.Resource,
		AuthorizationServers: as,
		ScopesSupported:      []string{"openid", "profile", "email"},
		ResourceName:         "Turnstile demo API",
		ResourceDocumentation: "Demo resource server bundled with cmd/demo",
		WithDefaults:         true,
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

// ClaimsSummary returns a shallow map of JWT claims for debugging.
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