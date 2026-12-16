package oauth2

import (
	"fmt"
	"strings"
	"time"
)

// Assertion URN types and token endpoint client authentication method names
// (RFC 7521, https://www.rfc-editor.org/rfc/rfc7521;
// RFC 7522, https://www.rfc-editor.org/rfc/rfc7522;
// RFC 7523, https://www.rfc-editor.org/rfc/rfc7523).
const (
	// ClientAssertionTypeJWTBearer is the client_assertion_type URN for JWT
	// client authentication (RFC 7523 section 2.2, https://www.rfc-editor.org/rfc/rfc7523#section-2.2).
	ClientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// GrantTypeJWTBearer is the grant_type URN for JWT bearer authorization grants
	// (RFC 7523 section 2.1, https://www.rfc-editor.org/rfc/rfc7523#section-2.1).
	GrantTypeJWTBearer GrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	// ClientAssertionTypeSAML2Bearer is the client_assertion_type URN for SAML 2.0
	// client authentication (RFC 7522 section 2.2, https://www.rfc-editor.org/rfc/rfc7522#section-2.2).
	ClientAssertionTypeSAML2Bearer = "urn:ietf:params:oauth:client-assertion-type:saml2-bearer"
	// GrantTypeSAML2Bearer is the grant_type URN for SAML 2.0 bearer authorization
	// grants (RFC 7522 section 2.1, https://www.rfc-editor.org/rfc/rfc7522#section-2.1).
	GrantTypeSAML2Bearer GrantType = "urn:ietf:params:oauth:grant-type:saml2-bearer"

	// ClientAuthPrivateKeyJWT identifies asymmetric JWT client authentication
	// (OpenID Connect Core 1.0 section 9, https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication).
	ClientAuthPrivateKeyJWT = "private_key_jwt"
	// ClientAuthClientSecretJWT identifies symmetric HS* JWT client authentication
	// (OpenID Connect Core 1.0 section 9, https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication).
	ClientAuthClientSecretJWT = "client_secret_jwt"
)

// AssertionPurpose distinguishes client authentication assertions from
// authorization grant assertions (RFC 7521 section 4,
// https://www.rfc-editor.org/rfc/rfc7521#section-4).
type AssertionPurpose int

const (
	// AssertionForClientAuth validates an assertion presented for token endpoint
	// client authentication (RFC 7521 section 4.2, https://www.rfc-editor.org/rfc/rfc7521#section-4.2).
	AssertionForClientAuth AssertionPurpose = iota
	// AssertionForGrant validates an assertion presented as an authorization grant
	// (RFC 7521 section 4.1, https://www.rfc-editor.org/rfc/rfc7521#section-4.1).
	AssertionForGrant
)

// AssertionClaims holds the normalized, profile-independent assertion claims
// required by RFC 7521 section 5.2 (https://www.rfc-editor.org/rfc/rfc7521#section-5.2).
type AssertionClaims struct {
	// Issuer identifies the entity that issued the assertion (RFC 7521 section 5.2).
	Issuer string
	// Subject identifies the principal (user or client_id) of the assertion (RFC 7521 section 5.2).
	Subject string
	// Audience lists the intended recipient(s) of the assertion (RFC 7521 section 5.2).
	Audience []string
	// ExpiresAt is the expiration instant after which the assertion is rejected.
	ExpiresAt time.Time
	// NotBefore is the optional instant before which the assertion is not yet valid.
	NotBefore time.Time
	// IssuedAt is the optional issuance timestamp.
	IssuedAt time.Time
	// ID is the optional unique assertion identifier (jti / SAML ID).
	ID string
	// Extra holds profile-specific claims not mapped to standard fields.
	Extra map[string]any
}

// AssertionValidateOptions configures RFC 7521 section 5.2 and RFC 10070
// common assertion claim validation.
type AssertionValidateOptions struct {
	// ExpectedAudiences lists acceptable audience values (AS issuer or token
	// endpoint URL) for authorization grants (RFC 7523 as updated by RFC 10070,
	// see ARCHITECTURE.md).
	ExpectedAudiences []string
	// RequireSoleAudience, when non-empty, requires Audience to contain exactly
	// that single value — the AS issuer identifier — for client authentication
	// assertions (RFC 10070, see ARCHITECTURE.md).
	RequireSoleAudience string
	// ExpectedIssuer, when non-empty, must equal AssertionClaims.Issuer.
	ExpectedIssuer string
	// ExpectedSubject, when non-empty, must equal AssertionClaims.Subject.
	ExpectedSubject string
	// RequireSubject requires a non-empty Subject (standard for grants and client auth).
	RequireSubject bool
	// Now overrides the current time for expiration and not-before checks; defaults to time.Now.
	Now time.Time
	// ClockSkew allows small clock differences between issuer and AS (default 30s).
	ClockSkew time.Duration
	// InvalidCode selects the OAuth error code returned on failure (default ErrInvalidGrant).
	InvalidCode ErrorCode
}

// ValidateAssertionClaims enforces RFC 7521 section 5.2 general assertion
// processing rules (https://www.rfc-editor.org/rfc/rfc7521#section-5.2) and
// RFC 10070 sole-audience rules for client authentication (see ARCHITECTURE.md).
//
// RFC 7521 section 5.2:
//
//	"The assertion MUST contain an Issuer. The Issuer identifies the entity
//	that issued the assertion as recognized by the authorization server."
//	"The assertion MUST contain a Subject."
func ValidateAssertionClaims(c AssertionClaims, opts AssertionValidateOptions) error {
	code := opts.InvalidCode
	if code == "" {
		code = ErrInvalidGrant
	}
	fail := func(desc string) error { return NewError(code, desc) }

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	skew := opts.ClockSkew
	if skew == 0 {
		skew = 30 * time.Second
	}
	if c.Issuer == "" {
		return fail("assertion missing issuer")
	}
	if opts.ExpectedIssuer != "" && c.Issuer != opts.ExpectedIssuer {
		return fail("assertion issuer mismatch")
	}
	if opts.RequireSubject && c.Subject == "" {
		return fail("assertion missing subject")
	}
	if opts.ExpectedSubject != "" && c.Subject != opts.ExpectedSubject {
		return fail("assertion subject mismatch")
	}
	if c.ExpiresAt.IsZero() {
		return fail("assertion missing expiry")
	}
	if !now.Before(c.ExpiresAt.Add(skew)) {
		return fail("assertion expired")
	}
	if !c.NotBefore.IsZero() && now.Add(skew).Before(c.NotBefore) {
		return fail("assertion not yet valid")
	}
	// RFC 10070 (paraphrase, see ARCHITECTURE.md): client-authentication JWTs
	// must set aud to the sole authorization server issuer identifier to prevent
	// cross-endpoint assertion replay.
	if opts.RequireSoleAudience != "" {
		want := strings.TrimRight(opts.RequireSoleAudience, "/")
		if len(c.Audience) != 1 || strings.TrimRight(c.Audience[0], "/") != want {
			return fail("assertion audience must be the authorization server issuer identifier")
		}
	} else if len(opts.ExpectedAudiences) > 0 && !audienceMatches(c.Audience, opts.ExpectedAudiences) {
		return fail("assertion audience mismatch")
	}
	return nil
}

func audienceMatches(got, want []string) bool {
	if len(got) == 0 {
		return false
	}
	norm := func(s string) string { return strings.TrimRight(s, "/") }
	wantSet := make(map[string]struct{}, len(want))
	for _, w := range want {
		wantSet[norm(w)] = struct{}{}
	}
	for _, g := range got {
		if _, ok := wantSet[norm(g)]; ok {
			return true
		}
	}
	return false
}

// AssertionProfile verifies a concrete assertion format such as JWT Bearer
// (RFC 7523) or SAML 2.0 Bearer (RFC 7522) within the RFC 7521 framework
// (https://www.rfc-editor.org/rfc/rfc7521).
// Implementations must be safe for concurrent use by multiple goroutines.
type AssertionProfile interface {
	// Type returns the client_assertion_type or grant_type URN handled by this profile.
	Type() string
	// Verify parses and cryptographically verifies assertion for purpose,
	// returning normalized AssertionClaims.
	Verify(assertion string, purpose AssertionPurpose) (AssertionClaims, error)
}

// AssertionRegistry dispatches RFC 7521 assertion verification by type URN
// (https://www.rfc-editor.org/rfc/rfc7521).
// Register profiles during server initialization; concurrent reads via Lookup,
// Types, and Verify are safe once registration is complete.
type AssertionRegistry struct {
	profiles map[string]AssertionProfile
}

// NewAssertionRegistry constructs an empty AssertionRegistry.
func NewAssertionRegistry() *AssertionRegistry {
	return &AssertionRegistry{profiles: make(map[string]AssertionProfile)}
}

// Register adds or replaces an AssertionProfile keyed by p.Type().
func (r *AssertionRegistry) Register(p AssertionProfile) error {
	if r == nil {
		return fmt.Errorf("oauth2: nil assertion registry")
	}
	if p == nil || p.Type() == "" {
		return fmt.Errorf("oauth2: assertion profile type is required")
	}
	r.profiles[p.Type()] = p
	return nil
}

// Lookup returns the registered AssertionProfile for typeURN, if any.
func (r *AssertionRegistry) Lookup(typeURN string) (AssertionProfile, bool) {
	if r == nil {
		return nil, false
	}
	p, ok := r.profiles[typeURN]
	return p, ok
}

// Types returns the list of registered assertion type URNs.
func (r *AssertionRegistry) Types() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.profiles))
	for t := range r.profiles {
		out = append(out, t)
	}
	return out
}

// Verify resolves the AssertionProfile for typeURN, cryptographically verifies
// assertion, and applies ValidateAssertionClaims with opts
// (RFC 7521 section 5.2, https://www.rfc-editor.org/rfc/rfc7521#section-5.2).
func (r *AssertionRegistry) Verify(typeURN, assertion string, purpose AssertionPurpose, opts AssertionValidateOptions) (AssertionClaims, error) {
	if assertion == "" {
		code := opts.InvalidCode
		if code == "" {
			code = ErrInvalidGrant
		}
		return AssertionClaims{}, NewError(code, "assertion is required")
	}
	if typeURN == "" {
		return AssertionClaims{}, NewError(ErrInvalidRequest, "assertion type is required")
	}
	p, ok := r.Lookup(typeURN)
	if !ok {
		return AssertionClaims{}, NewError(ErrInvalidRequest, "unsupported assertion type")
	}
	claims, err := p.Verify(assertion, purpose)
	if err != nil {
		return AssertionClaims{}, err
	}
	if err := ValidateAssertionClaims(claims, opts); err != nil {
		return AssertionClaims{}, err
	}
	return claims, nil
}

// AssertionAudiencesForAS builds the acceptable audience list for authorization
// grant assertions (RFC 7523 section 3 as updated by RFC 10070, see
// ARCHITECTURE.md): the AS issuer identifier and/or token endpoint URL.
func AssertionAudiencesForAS(issuer, tokenEndpoint string) []string {
	var out []string
	if issuer != "" {
		out = append(out, strings.TrimRight(issuer, "/"))
	}
	if tokenEndpoint != "" {
		out = append(out, strings.TrimRight(tokenEndpoint, "/"))
	}
	return out
}

// ClientAuthenticationJWTType is the explicit JWS "typ" header value for client
// authentication JWTs (RFC 10070, see ARCHITECTURE.md).
const ClientAuthenticationJWTType = "client-authentication+jwt"

// IssuerAudience normalizes the authorization server issuer identifier used as
// the sole required "aud" claim for client authentication assertions
// (RFC 10070, see ARCHITECTURE.md).
func IssuerAudience(issuer string) string {
	return strings.TrimRight(issuer, "/")
}

// UsesAssertionClientAuth reports whether the client authenticates at the token
// endpoint using JWT assertions (private_key_jwt or client_secret_jwt,
// RFC 7523 section 2.2 / OpenID Connect Core 1.0 section 9).
func (c *Client) UsesAssertionClientAuth() bool {
	if c == nil {
		return false
	}
	switch c.TokenEndpointAuthMethod {
	case ClientAuthPrivateKeyJWT, ClientAuthClientSecretJWT:
		return true
	default:
		return false
	}
}
