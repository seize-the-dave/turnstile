package http

import (
	"context"

	"go-auth/internal/oauth2/issuer"
)

type issuerContextKey struct{}

// WithIssuerInstance attaches the resolved multi-issuer [issuer.Instance] to
// ctx for downstream OAuth 2.0 / OIDC HTTP handlers (see ARCHITECTURE.md
// "Multi-issuer (hostname routing)").
func WithIssuerInstance(ctx context.Context, inst *issuer.Instance) context.Context {
	return context.WithValue(ctx, issuerContextKey{}, inst)
}

// IssuerInstanceFromContext retrieves the [issuer.Instance] stored on ctx by
// the Host-allowlist routing middleware, returning (nil, false) if absent.
func IssuerInstanceFromContext(ctx context.Context) (*issuer.Instance, bool) {
	inst, ok := ctx.Value(issuerContextKey{}).(*issuer.Instance)
	return inst, ok
}
