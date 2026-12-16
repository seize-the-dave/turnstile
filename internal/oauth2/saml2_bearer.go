package oauth2

import (
	"crypto/x509"
	"strings"

	"go-auth/internal/saml"
)

// SAML2BearerGrantProfile implements AssertionProfile for SAML 2.0 bearer
// assertions used as OAuth 2.0 authorization grants
// (RFC 7522 section 2.1 and section 3.1, https://www.rfc-editor.org/rfc/rfc7522#section-2.1).
// Safe for concurrent use once TrustedIssuers and AcceptableRecipients are configured.
type SAML2BearerGrantProfile struct {
	// TrustedIssuers maps SAML Assertion Issuer entity IDs to verifying X.509 certificates.
	TrustedIssuers map[string][]*x509.Certificate
	// AcceptableRecipients lists allowed SubjectConfirmationData@Recipient URLs
	// (typically the authorization server's token endpoint URL, RFC 7522 section 3).
	AcceptableRecipients []string
}

// Type returns GrantTypeSAML2Bearer (RFC 7522 section 2.1).
func (p *SAML2BearerGrantProfile) Type() string { return string(GrantTypeSAML2Bearer) }

// Verify decodes, verifies the XML-DSig signature of, and extracts
// AssertionClaims from a base64url-encoded SAML 2.0 bearer assertion grant
// (RFC 7522 section 2.1 and section 3, https://www.rfc-editor.org/rfc/rfc7522#section-3).
func (p *SAML2BearerGrantProfile) Verify(assertion string, purpose AssertionPurpose) (AssertionClaims, error) {
	if purpose != AssertionForGrant {
		return AssertionClaims{}, NewError(ErrInvalidGrant, "saml2-bearer profile is for authorization grants")
	}
	return p.verify(assertion, ErrInvalidGrant)
}

func (p *SAML2BearerGrantProfile) verify(assertion string, failCode ErrorCode) (AssertionClaims, error) {
	if p == nil || len(p.TrustedIssuers) == 0 {
		return AssertionClaims{}, NewError(failCode, "no trusted SAML issuers configured")
	}
	return verifySAMLAssertion(assertion, p.TrustedIssuers, p.AcceptableRecipients, failCode)
}

// ClientAssertionSAML2Profile implements AssertionProfile for SAML 2.0 bearer
// assertions used for token endpoint client authentication
// (RFC 7522 section 2.2 and section 3.2, https://www.rfc-editor.org/rfc/rfc7522#section-2.2).
// The SAML Assertion Subject must identify the authenticating client_id.
// Safe for concurrent use once TrustedIssuers and AcceptableRecipients are configured.
type ClientAssertionSAML2Profile struct {
	// TrustedIssuers maps trusted IdP entity IDs to verifying X.509 certificates.
	TrustedIssuers map[string][]*x509.Certificate
	// AcceptableRecipients lists allowed SubjectConfirmationData@Recipient URLs
	// (RFC 7522 section 3).
	AcceptableRecipients []string
}

// Type returns ClientAssertionTypeSAML2Bearer (RFC 7522 section 2.2).
func (p *ClientAssertionSAML2Profile) Type() string { return ClientAssertionTypeSAML2Bearer }

// Verify decodes, verifies the XML-DSig signature of, and extracts
// AssertionClaims from a base64url-encoded SAML 2.0 client authentication
// assertion (RFC 7522 section 2.2 and section 3, https://www.rfc-editor.org/rfc/rfc7522#section-3).
func (p *ClientAssertionSAML2Profile) Verify(assertion string, purpose AssertionPurpose) (AssertionClaims, error) {
	if purpose != AssertionForClientAuth {
		return AssertionClaims{}, NewError(ErrInvalidClient, "saml2-bearer client assertion profile is for client authentication")
	}
	if p == nil || len(p.TrustedIssuers) == 0 {
		return AssertionClaims{}, NewError(ErrInvalidClient, "no trusted SAML issuers configured")
	}
	return verifySAMLAssertion(assertion, p.TrustedIssuers, p.AcceptableRecipients, ErrInvalidClient)
}

func verifySAMLAssertion(assertion string, trusted map[string][]*x509.Certificate, recipients []string, failCode ErrorCode) (AssertionClaims, error) {
	raw, err := saml.DecodeBase64URL(assertion)
	if err != nil {
		return AssertionClaims{}, NewError(failCode, "invalid saml assertion encoding")
	}
	parsed, err := saml.Parse(raw)
	if err != nil {
		return AssertionClaims{}, NewError(failCode, "invalid saml assertion")
	}
	certs, ok := trusted[parsed.Issuer]
	if !ok || len(certs) == 0 {
		return AssertionClaims{}, NewError(failCode, "untrusted saml assertion issuer")
	}
	if err := saml.VerifySignature(raw, certs); err != nil {
		return AssertionClaims{}, NewError(failCode, "invalid saml assertion signature")
	}
	if parsed.Subject == "" {
		return AssertionClaims{}, NewError(failCode, "saml assertion missing subject")
	}
	if len(recipients) > 0 {
		if parsed.Recipient == "" {
			return AssertionClaims{}, NewError(failCode, "saml assertion missing SubjectConfirmation Recipient")
		}
		if !recipientAllowed(parsed.Recipient, recipients) {
			return AssertionClaims{}, NewError(failCode, "saml assertion Recipient mismatch")
		}
	}

	claims := AssertionClaims{
		Issuer:    parsed.Issuer,
		Subject:   parsed.Subject,
		Audience:  append([]string(nil), parsed.Audience...),
		ExpiresAt: parsed.NotAfter,
		NotBefore: parsed.NotBefore,
		IssuedAt:  parsed.IssuedAt,
		ID:        parsed.ID,
		Extra: map[string]any{
			"saml_recipient": parsed.Recipient,
		},
	}
	if !parsed.ConfirmationNotAfter.IsZero() &&
		(claims.ExpiresAt.IsZero() || parsed.ConfirmationNotAfter.Before(claims.ExpiresAt)) {
		claims.ExpiresAt = parsed.ConfirmationNotAfter
	}
	return claims, nil
}

func recipientAllowed(got string, want []string) bool {
	norm := func(s string) string { return strings.TrimRight(s, "/") }
	g := norm(got)
	for _, w := range want {
		if norm(w) == g {
			return true
		}
	}
	return false
}

// RegisterSAML2Profiles registers both SAML2BearerGrantProfile and
// ClientAssertionSAML2Profile on r when trusted is non-empty, binding
// SubjectConfirmationData@Recipient to tokenEndpoint when non-empty
// (RFC 7522 section 2 and section 3, https://www.rfc-editor.org/rfc/rfc7522).
func (r *AssertionRegistry) RegisterSAML2Profiles(trusted map[string][]*x509.Certificate, tokenEndpoint string) {
	if r == nil || len(trusted) == 0 {
		return
	}
	var recipients []string
	if tokenEndpoint != "" {
		recipients = []string{strings.TrimRight(tokenEndpoint, "/")}
	}
	_ = r.Register(&SAML2BearerGrantProfile{
		TrustedIssuers:       trusted,
		AcceptableRecipients: recipients,
	})
	_ = r.Register(&ClientAssertionSAML2Profile{
		TrustedIssuers:       trusted,
		AcceptableRecipients: recipients,
	})
}
