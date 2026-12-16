package oauth2

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
)

// Token endpoint authentication method identifiers for Mutual-TLS OAuth 2.0
// client authentication (RFC 8705 section 2, https://www.rfc-editor.org/rfc/rfc8705#section-2).
const (
	// ClientAuthTLSClientAuth identifies PKI Mutual-TLS client authentication
	// (RFC 8705 section 2.1, https://www.rfc-editor.org/rfc/rfc8705#section-2.1).
	ClientAuthTLSClientAuth = "tls_client_auth"
	// ClientAuthSelfSignedTLSClientAuth identifies Self-Signed Certificate
	// Mutual-TLS client authentication (RFC 8705 section 2.2,
	// https://www.rfc-editor.org/rfc/rfc8705#section-2.2).
	ClientAuthSelfSignedTLSClientAuth = "self_signed_tls_client_auth"
)

// CertificateSHA256Thumbprint computes the unpadded base64url-encoded SHA-256
// digest of the DER-encoded X.509 certificate for the "x5t#S256" confirmation
// method member (RFC 8705 section 3.1, https://www.rfc-editor.org/rfc/rfc8705#section-3.1).
//
// RFC 8705 section 3.1:
//
//	"The value of the \"x5t#S256\" member is a base64url-encoded [RFC4648]
//	SHA-256 [SHS] hash (a.k.a., thumbprint, fingerprint, or digest) of the DER
//	encoding [X690] of the X.509 certificate [RFC5280]. The base64url-encoded
//	value MUST omit all trailing pad '=' characters and MUST NOT include any
//	line breaks, whitespace, or other additional characters."
func CertificateSHA256Thumbprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// MatchTLSClientAuth validates a presented X.509 client certificate against the
// client's single registered PKI subject indicator (Subject DN or SAN) for
// tls_client_auth (RFC 8705 section 2.1, https://www.rfc-editor.org/rfc/rfc8705#section-2.1).
//
// RFC 8705 section 2.1:
//
//	"Only one subject name value of any type is used for each client."
//	"The client is successfully authenticated if the subject information in
//	the certificate matches the single expected subject configured or
//	registered for that particular client."
func MatchTLSClientAuth(client *Client, cert *x509.Certificate) error {
	if client == nil || cert == nil {
		return NewError(ErrInvalidClient, "client authentication failed")
	}
	switch {
	case client.TLSClientAuthSubjectDN != "":
		if cert.Subject.String() != client.TLSClientAuthSubjectDN {
			return NewError(ErrInvalidClient, "client authentication failed")
		}
		return nil
	case client.TLSClientAuthSANDNS != "":
		for _, dns := range cert.DNSNames {
			if strings.EqualFold(dns, client.TLSClientAuthSANDNS) {
				return nil
			}
		}
		return NewError(ErrInvalidClient, "client authentication failed")
	case client.TLSClientAuthSANURI != "":
		for _, u := range cert.URIs {
			if u != nil && u.String() == client.TLSClientAuthSANURI {
				return nil
			}
		}
		return NewError(ErrInvalidClient, "client authentication failed")
	case client.TLSClientAuthSANIP != "":
		want := net.ParseIP(client.TLSClientAuthSANIP)
		if want == nil {
			return NewError(ErrInvalidClient, "client authentication failed")
		}
		for _, ip := range cert.IPAddresses {
			if ip.Equal(want) {
				return nil
			}
		}
		return NewError(ErrInvalidClient, "client authentication failed")
	case client.TLSClientAuthSANEmail != "":
		for _, email := range cert.EmailAddresses {
			if strings.EqualFold(email, client.TLSClientAuthSANEmail) {
				return nil
			}
		}
		return NewError(ErrInvalidClient, "client authentication failed")
	default:
		return NewError(ErrInvalidClient, "tls_client_auth subject not configured")
	}
}

// MatchSelfSignedTLSClientAuth validates a presented X.509 client certificate
// by comparing its SHA-256 thumbprint (x5t#S256) against the client's
// registered TLSClientCertificateThumbprints
// (RFC 8705 section 2.2, https://www.rfc-editor.org/rfc/rfc8705#section-2.2).
func MatchSelfSignedTLSClientAuth(client *Client, cert *x509.Certificate) error {
	if client == nil || cert == nil {
		return NewError(ErrInvalidClient, "client authentication failed")
	}
	// RFC 8705 section 2.2 / section 3.1: bind authentication to the exact
	// SHA-256 DER thumbprint of the presented client certificate.
	thumb := CertificateSHA256Thumbprint(cert)
	for _, want := range client.TLSClientCertificateThumbprints {
		if want == thumb {
			return nil
		}
	}
	return NewError(ErrInvalidClient, "client authentication failed")
}

// UsesMTLSClientAuth reports whether the client is configured to authenticate
// via RFC 8705 Mutual-TLS (tls_client_auth or self_signed_tls_client_auth,
// https://www.rfc-editor.org/rfc/rfc8705#section-2).
func (c *Client) UsesMTLSClientAuth() bool {
	if c == nil {
		return false
	}
	switch c.TokenEndpointAuthMethod {
	case ClientAuthTLSClientAuth, ClientAuthSelfSignedTLSClientAuth:
		return true
	default:
		return false
	}
}

// ValidateClientCertificateAuth authenticates client using the peer TLS
// certificate presented on the token endpoint connection, dispatching to
// MatchTLSClientAuth or MatchSelfSignedTLSClientAuth according to
// client.TokenEndpointAuthMethod (RFC 8705 section 2,
// https://www.rfc-editor.org/rfc/rfc8705#section-2).
func ValidateClientCertificateAuth(client *Client, cert *x509.Certificate) error {
	if client == nil {
		return NewError(ErrInvalidClient, "client authentication failed")
	}
	if cert == nil {
		return NewError(ErrInvalidClient, "client certificate required")
	}
	switch client.TokenEndpointAuthMethod {
	case ClientAuthTLSClientAuth:
		return MatchTLSClientAuth(client, cert)
	case ClientAuthSelfSignedTLSClientAuth:
		return MatchSelfSignedTLSClientAuth(client, cert)
	default:
		return fmt.Errorf("%w: client is not configured for mTLS auth", NewError(ErrInvalidClient, "client authentication failed"))
	}
}
