package oauth2

import (
	"crypto/x509"
	"encoding/json"
	"strings"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jws"
)

// FAPICIBAMaxRequestLifetime is the maximum allowed lifetime of a FAPI CIBA
// signed authentication request (FAPI CIBA Profile §5.2.2 #13: 60 minutes).
const FAPICIBAMaxRequestLifetime = 60 * time.Minute

// ClientAllowsFAPICIBAAuth reports whether the client's token_endpoint_auth_method
// satisfies FAPI CIBA Profile §5.2.2 (mTLS or private_key_jwt).
func ClientAllowsFAPICIBAAuth(c *Client) bool {
	if c == nil {
		return false
	}
	switch c.TokenEndpointAuthMethod {
	case ClientAuthTLSClientAuth, ClientAuthSelfSignedTLSClientAuth, ClientAuthPrivateKeyJWT:
		return true
	default:
		return false
	}
}

// ValidateFAPICIBAClient checks that the client meets FAPI CIBA Profile
// authentication and delivery mode requirements.
func ValidateFAPICIBAClient(c *Client) error {
	if c == nil {
		return NewError(ErrInvalidClient, "unknown client")
	}
	if !ClientAllowsFAPICIBAAuth(c) {
		return NewError(ErrUnauthorizedClient, "FAPI CIBA requires tls_client_auth, self_signed_tls_client_auth, or private_key_jwt")
	}
	if c.BackchannelTokenDeliveryMode == CIBADeliveryPush {
		return NewError(ErrUnauthorizedClient, "FAPI CIBA does not permit push token delivery mode")
	}
	return nil
}

// ValidateFAPICIBASenderConstrained verifies that a FAPI CIBA token request
// presents either a DPoP proof (RFC 9449) or an mTLS client certificate (RFC 8705).
func ValidateFAPICIBASenderConstrained(proof *DPoPProof, clientCert *x509.Certificate) error {
	if proof == nil && clientCert == nil {
		return NewError(ErrInvalidRequest, "FAPI CIBA requires sender-constrained access tokens (mTLS or DPoP)")
	}
	return nil
}

// CIBARequestClaims holds backchannel authentication parameters extracted from
// a signed CIBA request JWT (OpenID CIBA Core §7.1.1 / FAPI CIBA Profile §5.2.2).
type CIBARequestClaims struct {
	Scope           Scope
	LoginHint       string
	IDTokenHint     string
	LoginHintToken  string
	BindingMessage  string
	UserCode        string
	RequestedExpiry int
	Resources       []string
	Nonce           string
	ACRValues       []string
	JTI             string
}

// ExpandCIBARequestObject verifies a signed CIBA backchannel authentication
// request JWT and extracts its parameters. When fapiStrict is true, FAPI CIBA
// Profile §5.2.2 constraints (iat, nbf, jti, max 60m lifetime) are enforced.
func ExpandCIBARequestObject(requestJWT string, client *Client, issuer string, now time.Time, fapiStrict bool) (CIBARequestClaims, error) {
	if requestJWT == "" {
		return CIBARequestClaims{}, NewError(ErrInvalidRequest, "request is required")
	}
	if client == nil {
		return CIBARequestClaims{}, NewError(ErrInvalidClient, "unknown client")
	}
	if client.JWKS == nil || len(client.JWKS.Keys) == 0 {
		return CIBARequestClaims{}, NewError(ErrInvalidRequest, "client has no JWKS for request object verification")
	}

	allowed := client.RequestObjectSigningAlgs
	if len(allowed) == 0 {
		allowed = []string{"RS256", "ES256", "RS384", "ES384", "RS512", "ES512"}
	}
	compact, err := jws.Verify(requestJWT, jws.VerifyOptions{
		Algorithms: jwa.AsymmetricRegistry(),
		Allowed:    allowed,
		KeyFunc:    jwksKeyFunc(client.JWKS),
	})
	if err != nil {
		return CIBARequestClaims{}, NewError(ErrInvalidRequest, "invalid request object")
	}

	var claims map[string]any
	if err := json.Unmarshal(compact.Payload, &claims); err != nil {
		return CIBARequestClaims{}, NewError(ErrInvalidRequest, "invalid request object claims")
	}

	iss, _ := claimString(claims, "iss")
	if iss == "" || iss != client.ID {
		return CIBARequestClaims{}, NewError(ErrInvalidRequest, "request object iss mismatch")
	}
	if issuer != "" {
		if err := matchAudience(claims["aud"], issuer); err != nil {
			return CIBARequestClaims{}, NewError(ErrInvalidRequest, err.Error())
		}
	}

	exp, hasExp := claimNumericDate(claims, "exp")
	if !hasExp {
		return CIBARequestClaims{}, NewError(ErrInvalidRequest, "request object exp is required")
	}
	if !now.Before(exp) {
		return CIBARequestClaims{}, NewError(ErrInvalidRequest, "request object expired")
	}

	iat, hasIAT := claimNumericDate(claims, "iat")
	nbf, hasNBF := claimNumericDate(claims, "nbf")
	jti, _ := claimString(claims, "jti")
	jti = strings.TrimSpace(jti)

	if fapiStrict {
		if !hasIAT {
			return CIBARequestClaims{}, NewError(ErrInvalidRequest, "FAPI CIBA request object iat is required")
		}
		if now.Before(iat) {
			return CIBARequestClaims{}, NewError(ErrInvalidRequest, "FAPI CIBA request object iat is in the future")
		}
		if !hasNBF {
			return CIBARequestClaims{}, NewError(ErrInvalidRequest, "FAPI CIBA request object nbf is required")
		}
		if now.Before(nbf) {
			return CIBARequestClaims{}, NewError(ErrInvalidRequest, "FAPI CIBA request object not yet valid")
		}
		if now.Sub(nbf) > FAPICIBAMaxRequestLifetime {
			return CIBARequestClaims{}, NewError(ErrInvalidRequest, "FAPI CIBA request object nbf is too far in the past")
		}
		if exp.Sub(nbf) > FAPICIBAMaxRequestLifetime {
			return CIBARequestClaims{}, NewError(ErrInvalidRequest, "FAPI CIBA request object lifetime exceeds 60 minutes")
		}
		if jti == "" {
			return CIBARequestClaims{}, NewError(ErrInvalidRequest, "FAPI CIBA request object jti is required")
		}
	} else {
		if hasNBF && now.Before(nbf) {
			return CIBARequestClaims{}, NewError(ErrInvalidRequest, "request object not yet valid")
		}
	}

	out := CIBARequestClaims{
		JTI: jti,
	}
	if v, ok := claimString(claims, "scope"); ok {
		out.Scope = ParseScope(v)
	}
	if v, ok := claimString(claims, "login_hint"); ok {
		out.LoginHint = v
	}
	if v, ok := claimString(claims, "id_token_hint"); ok {
		out.IDTokenHint = v
	}
	if v, ok := claimString(claims, "login_hint_token"); ok {
		out.LoginHintToken = v
	}
	if v, ok := claimString(claims, "binding_message"); ok {
		out.BindingMessage = v
	}
	if v, ok := claimString(claims, "user_code"); ok {
		out.UserCode = v
	}
	if v, ok := claimString(claims, "nonce"); ok {
		out.Nonce = v
	}
	if v, ok := claimString(claims, "acr_values"); ok {
		out.ACRValues = ParseACRValues(v)
	}
	if resources, ok := claimStringSlice(claims, "resource"); ok {
		out.Resources = resources
	}
	if n, ok := claimNumericDate(claims, "requested_expiry"); ok {
		secs := int(n.Unix())
		if secs <= 0 {
			return CIBARequestClaims{}, NewError(ErrInvalidRequest, "invalid requested_expiry")
		}
		out.RequestedExpiry = secs
	}
	return out, nil
}
