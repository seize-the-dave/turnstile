// Package saml provides minimal SAML 2.0 Assertion parsing and enveloped
// XML-DSig verification for OAuth 2.0 SAML 2.0 Bearer Assertion profiles
// (RFC 7522).
//
// Standards implemented:
//   - RFC 7522: Security Assertion Markup Language (SAML) 2.0 Profile for OAuth 2.0
//     Client Authentication and Authorization Grants (https://www.rfc-editor.org/rfc/rfc7522)
//   - OASIS SAML 2.0 Core: Assertions and Protocols for the OASIS Security
//     Assertion Markup Language (SAML) V2.0
//     (https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)
//
// # Security notes
//
// [Parse] extracts fields from XML without verifying any digital signature.
// Callers MUST invoke [VerifySignature] against trusted issuer certificates
// before trusting any parsed [Assertion] fields (RFC 7522 section 3 item 9).
package saml

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// SAML 2.0 XML namespace and subject confirmation URNs (SAML 2.0 Core
// sections 2.3.3 and 2.4.1.1; RFC 7522 section 3,
// https://www.rfc-editor.org/rfc/rfc7522#section-3).
const (
	// NSAssertion is the OASIS SAML 2.0 Assertion XML namespace URI
	// (SAML 2.0 Core section 2.3.3).
	NSAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"

	// BearerConfirmationURN is the SAML 2.0 Bearer SubjectConfirmation Method
	// URI required by RFC 7522 section 3 item 5
	// (https://www.rfc-editor.org/rfc/rfc7522#section-3).
	BearerConfirmationURN = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
)

// Assertion holds the SAML 2.0 Assertion fields required for RFC 7522 section 3
// authorization grant and client authentication processing
// (https://www.rfc-editor.org/rfc/rfc7522#section-3).
type Assertion struct {
	ID        string
	Issuer    string
	Subject   string
	Audience  []string
	NotBefore time.Time
	NotAfter  time.Time
	// ConfirmationNotAfter is NotOnOrAfter from the bearer SubjectConfirmationData, if present.
	ConfirmationNotAfter time.Time
	// Recipient is SubjectConfirmationData@Recipient (expected token endpoint URL), if present.
	Recipient string
	IssuedAt  time.Time
}

// DecodeBase64URL decodes an RFC 7522 "assertion" or "client_assertion"
// parameter into raw SAML Assertion XML bytes (RFC 7522 sections 2.1–2.2,
// https://www.rfc-editor.org/rfc/rfc7522#section-2.1).
//
// RFC 7522 section 2.1:
//
//	"The SAML Assertion XML data MUST be encoded using base64url, where the
//	encoding adheres to the definition in Section 5 of RFC 4648 [RFC4648]
//	and where the padding bits are set to zero."
//
// Accepts unpadded base64url first and falls back to padded base64url for
// interoperability. Returns an error if s is empty or invalid base64url.
// Safe for concurrent use.
func DecodeBase64URL(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("saml: empty assertion")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		// Accept standard base64url with padding for interoperability.
		raw, err = base64.URLEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("saml: invalid base64url assertion: %w", err)
		}
	}
	return raw, nil
}

// EncodeBase64URL encodes SAML Assertion XML bytes as unpadded base64url for
// use in the RFC 7522 "assertion" or "client_assertion" form parameter
// (RFC 7522 section 2.1, https://www.rfc-editor.org/rfc/rfc7522#section-2.1).
// Safe for concurrent use.
func EncodeBase64URL(xmlBytes []byte) string {
	return base64.RawURLEncoding.EncodeToString(xmlBytes)
}

type xmlAssertion struct {
	XMLName      xml.Name      `xml:"urn:oasis:names:tc:SAML:2.0:assertion Assertion"`
	ID           string        `xml:"ID,attr"`
	IssueInstant string        `xml:"IssueInstant,attr"`
	Issuer       string        `xml:"Issuer"`
	Subject      xmlSubject    `xml:"Subject"`
	Conditions   xmlConditions `xml:"Conditions"`
}

type xmlSubject struct {
	NameID               string                   `xml:"NameID"`
	SubjectConfirmations []xmlSubjectConfirmation `xml:"SubjectConfirmation"`
}

type xmlSubjectConfirmation struct {
	Method string                     `xml:"Method,attr"`
	Data   xmlSubjectConfirmationData `xml:"SubjectConfirmationData"`
}

type xmlSubjectConfirmationData struct {
	NotOnOrAfter string `xml:"NotOnOrAfter,attr"`
	Recipient    string `xml:"Recipient,attr"`
}

type xmlConditions struct {
	NotBefore            string                   `xml:"NotBefore,attr"`
	NotOnOrAfter         string                   `xml:"NotOnOrAfter,attr"`
	AudienceRestrictions []xmlAudienceRestriction `xml:"AudienceRestriction"`
}

type xmlAudienceRestriction struct {
	Audience []string `xml:"Audience"`
}

// Parse decodes a SAML 2.0 Assertion XML document and checks structural
// prerequisites required by RFC 7522 section 3 (https://www.rfc-editor.org/rfc/rfc7522#section-3):
// a non-empty Issuer, at least one bearer SubjectConfirmation, and a
// NotOnOrAfter expiration instant (paraphrase).
//
// Security: Parse does NOT verify any XML-DSig signature. Callers MUST call
// [VerifySignature] before trusting the returned [Assertion] (RFC 7522
// section 3 item 9). Safe for concurrent use.
func Parse(xmlBytes []byte) (*Assertion, error) {
	var raw xmlAssertion
	if err := xml.Unmarshal(xmlBytes, &raw); err != nil {
		return nil, fmt.Errorf("saml: parse assertion: %w", err)
	}
	if raw.Issuer == "" {
		return nil, fmt.Errorf("saml: missing Issuer")
	}
	out := &Assertion{
		ID:      raw.ID,
		Issuer:  strings.TrimSpace(raw.Issuer),
		Subject: strings.TrimSpace(raw.Subject.NameID),
	}
	if t, err := parseSAMLTime(raw.IssueInstant); err == nil {
		out.IssuedAt = t
	}
	if t, err := parseSAMLTime(raw.Conditions.NotBefore); err == nil {
		out.NotBefore = t
	}
	if t, err := parseSAMLTime(raw.Conditions.NotOnOrAfter); err == nil {
		out.NotAfter = t
	}
	for _, ar := range raw.Conditions.AudienceRestrictions {
		for _, a := range ar.Audience {
			a = strings.TrimSpace(a)
			if a != "" {
				out.Audience = append(out.Audience, a)
			}
		}
	}
	var foundBearer bool
	for _, sc := range raw.Subject.SubjectConfirmations {
		if sc.Method != BearerConfirmationURN {
			continue
		}
		foundBearer = true
		if t, err := parseSAMLTime(sc.Data.NotOnOrAfter); err == nil {
			out.ConfirmationNotAfter = t
		}
		out.Recipient = strings.TrimSpace(sc.Data.Recipient)
		break
	}
	if !foundBearer {
		return nil, fmt.Errorf("saml: missing bearer SubjectConfirmation")
	}
	if out.NotAfter.IsZero() && out.ConfirmationNotAfter.IsZero() {
		return nil, fmt.Errorf("saml: missing NotOnOrAfter expiry")
	}
	if out.NotAfter.IsZero() {
		out.NotAfter = out.ConfirmationNotAfter
	}
	return out, nil
}

func parseSAMLTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("empty")
	}
	// SAML typically uses UTC with optional fractional seconds.
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	return time.Parse(time.RFC3339, s)
}

// MemoryCertStore is an in-memory [dsig.X509CertificateStore] backed by a
// static slice of trusted issuer X.509 certificates.
// Safe for concurrent use provided Certs is not mutated after construction.
type MemoryCertStore struct {
	Certs []*x509.Certificate
}

// Certificates implements [dsig.X509CertificateStore] by returning s.Certs.
func (s MemoryCertStore) Certificates() ([]*x509.Certificate, error) {
	return s.Certs, nil
}

// VerifySignature verifies an enveloped XML Digital Signature on a SAML 2.0
// Assertion using trustedCerts (RFC 7522 section 3 item 9,
// https://www.rfc-editor.org/rfc/rfc7522#section-3; SAML 2.0 Core section 5.4):
//
//	"The Assertion MUST be digitally signed or have a Message Authentication
//	Code (MAC) applied by the issuer. The authorization server MUST reject
//	Assertions with an invalid signature or MAC."
//
// Returns an error if trustedCerts is empty, xmlBytes is malformed XML, or
// signature validation fails. Safe for concurrent use.
func VerifySignature(xmlBytes []byte, trustedCerts []*x509.Certificate) error {
	// RFC 7522 section 3 item 9: require at least one trusted issuer certificate
	// so unsigned or untrusted assertions can never validate.
	if len(trustedCerts) == 0 {
		return fmt.Errorf("saml: no trusted certificates")
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(xmlBytes); err != nil {
		return fmt.Errorf("saml: read xml: %w", err)
	}
	el := doc.Root()
	if el == nil {
		return fmt.Errorf("saml: empty xml")
	}
	ctx := dsig.NewDefaultValidationContext(MemoryCertStore{Certs: trustedCerts})
	ctx.IdAttribute = "ID"
	if _, err := ctx.Validate(el); err != nil {
		return fmt.Errorf("saml: signature verification failed: %w", err)
	}
	return nil
}

// SignAssertion attaches an enveloped XML-DSig signature to assertionEl using
// signer (SAML 2.0 Core section 5.4; RFC 7522 section 3 item 9,
// https://www.rfc-editor.org/rfc/rfc7522#section-3).
//
// Returns an error if signer is nil or XML signing fails.
func SignAssertion(assertionEl *etree.Element, signer *dsig.SigningContext) (*etree.Element, error) {
	if signer == nil {
		return nil, fmt.Errorf("saml: nil signing context")
	}
	return signer.SignEnveloped(assertionEl)
}
