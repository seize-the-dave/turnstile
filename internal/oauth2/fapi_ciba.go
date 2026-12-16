package oauth2

import (
	"crypto/x509"
	"encoding/json"
	"strings"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jws"
)

// FAPICIBAMaxRequestLifetime is the maximum allowed validity window (60
// minutes) for a signed FAPI CIBA authentication request object
// (FAPI CIBA Profile section 5.2.2,
// https://openid.net/specs/openid-financial-api-ciba-ID1.html#authorization-server,
// paraphrase: nbf must not be more than 60 minutes in the past and exp-nbf
// must not exceed 60 minutes).
const FAPICIBAMaxRequestLifetime = 60 * time.Minute

// ClientAllowsFAPICIBAAuth reports whether c uses a strong asymmetric client
// authentication method permitted by FAPI CIBA Profile section 5.2.2
// (https://openid.net/specs/openid-financial-api-ciba-ID1.html#authorization-server):
// tls_client_auth, self_signed_tls_client_auth, or private_key_jwt (paraphrase).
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

// ValidateFAPICIBAClient verifies that c satisfies FAPI CIBA Profile section
// 5.2.2 client authentication and token delivery mode restrictions
// (https://openid.net/specs/openid-financial-api-ciba-ID1.html#authorization-server,
// paraphrase: push delivery mode is prohibited and asymmetric client auth is required).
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
// presents a sender-constraining proof — either a DPoP proof (RFC 9449) or an
// mTLS client certificate (RFC 8705) — as required by FAPI CIBA Profile
// section 5.2.2 (https://openid.net/specs/openid-financial-api-ciba-ID1.html#authorization-server,
// paraphrase).
func ValidateFAPICIBASenderConstrained(proof *DPoPProof, clientCert *x509.Certificate) error {
	if proof == nil && clientCert == nil {
		return NewError(ErrInvalidRequest, "FAPI CIBA requires sender-constrained access tokens (mTLS or DPoP)")
	}
	return nil
}

// CIBARequestClaims holds backchannel authentication parameters extracted from
// a signed CIBA request object JWT
// (OpenID CIBA Core 1.0 section 7.1.1,
// https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#signed_authentication_request;
// FAPI CIBA Profile section 5.2.2).
type CIBARequestClaims struct {
	// Scope is the requested access scope.
	Scope Scope
	// LoginHint identifies the end-user via an email, phone, or subject hint.
	LoginHint string
	// IDTokenHint is a previously issued ID Token identifying the end-user.
	IDTokenHint string
	// LoginHintToken is an external signed token identifying the end-user.
	LoginHintToken string
	// BindingMessage is the human-readable message binding consumption and
	// authentication devices.
	BindingMessage string
	// UserCode is the optional user-entered secret code.
	UserCode string
	// RequestedExpiry is the client-requested auth_req_id lifetime in seconds.
	RequestedExpiry int
	// Resources are optional RFC 8707 resource indicators.
	Resources []string
	// Nonce is an optional nonce for ID Token binding.
	Nonce string
	// ACRValues lists requested ACR values in preference order.
	ACRValues []string
	// JTI is the unique JWT ID of the signed request object (required in FAPI CIBA).
	JTI string
}

// ExpandCIBARequestObject verifies a signed CIBA backchannel authentication
// request object JWT against client.JWKS and extracts its claims
// (OpenID CIBA Core 1.0 section 7.1.1,
// https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#signed_authentication_request).
//
// When fapiStrict is true, enforces FAPI CIBA Profile section 5.2.2 constraints
// (https://openid.net/specs/openid-financial-api-ciba-ID1.html#authorization-server,
// paraphrase): iat, nbf, exp, and jti are mandatory, iat/nbf must not be in the
// future, and the lifetime window must not exceed FAPICIBAMaxRequestLifetime.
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
