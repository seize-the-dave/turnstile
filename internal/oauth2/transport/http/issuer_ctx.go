package http

import (
	"context"

	"go-auth/internal/oauth2/issuer"
)

type issuerContextKey struct{}

// WithIssuerInstance attaches an issuer instance to the request context.
func WithIssuerInstance(ctx context.Context, inst *issuer.Instance) context.Context {
	return context.WithValue(ctx, issuerContextKey{}, inst)
}

// IssuerInstanceFromContext returns the issuer instance for this request.
func IssuerInstanceFromContext(ctx context.Context) (*issuer.Instance, bool) {
	inst, ok := ctx.Value(issuerContextKey{}).(*issuer.Instance)
	return inst, ok
}