package oauth2

import (
	"fmt"
	"net/url"
	"strings"
)

// DefaultProtectedResourceWellKnown is the default well-known URI path suffix
// for OAuth 2.0 Protected Resource Metadata (RFC 9728 section 3,
// https://www.rfc-editor.org/rfc/rfc9728#section-3).
const DefaultProtectedResourceWellKnown = "oauth-protected-resource"

// ProtectedResourceMetadata is the JSON metadata document published by a
// protected resource server (RFC 9728 section 2,
// https://www.rfc-editor.org/rfc/rfc9728#section-2).
type ProtectedResourceMetadata struct {
	// Resource is the protected resource's resource identifier URL (REQUIRED, RFC 9728 section 2).
	Resource string `json:"resource"`
	// AuthorizationServers lists issuer identifiers of authorization servers
	// trusted by this resource server (RFC 9728 section 2).
	AuthorizationServers []string `json:"authorization_servers,omitempty"`
	// JWKSURI is the URL of the resource server's public JWK Set (RFC 9728 section 2).
	JWKSURI string `json:"jwks_uri,omitempty"`
	// ScopesSupported lists OAuth 2.0 scopes accepted by this protected resource.
	ScopesSupported []string `json:"scopes_supported,omitempty"`
	// BearerMethodsSupported lists supported RFC 6750 bearer token presentation
	// methods, e.g. ["header"] (RFC 9728 section 2).
	BearerMethodsSupported []string `json:"bearer_methods_supported,omitempty"`
	// ResourceSigningAlgValuesSupported lists JWS algorithms supported by the RS.
	ResourceSigningAlgValuesSupported []string `json:"resource_signing_alg_values_supported,omitempty"`
	// ResourceName is a human-readable display name for the protected resource.
	ResourceName string `json:"resource_name,omitempty"`
	// ResourceDocumentation is a URL with developer documentation for the RS.
	ResourceDocumentation string `json:"resource_documentation,omitempty"`
	// ResourcePolicyURI is a URL describing the resource's data-usage policy.
	ResourcePolicyURI string `json:"resource_policy_uri,omitempty"`
	// ResourceTosURI is a URL describing the resource's terms of service.
	ResourceTosURI string `json:"resource_tos_uri,omitempty"`
	// TLSClientCertificateBoundAccessTokens indicates support for RFC 8705
	// mTLS certificate-bound access tokens (RFC 9728 section 2).
	TLSClientCertificateBoundAccessTokens bool `json:"tls_client_certificate_bound_access_tokens,omitempty"`
	// AuthorizationDetailsTypesSupported lists supported RFC 9396 RAR types.
	AuthorizationDetailsTypesSupported []string `json:"authorization_details_types_supported,omitempty"`
	// DPoPSigningAlgValuesSupported lists supported RFC 9449 DPoP proof JWS algorithms.
	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported,omitempty"`
	// DPoPBoundAccessTokensRequired indicates that this resource server requires
	// RFC 9449 DPoP-bound access tokens (RFC 9728 section 2).
	DPoPBoundAccessTokensRequired bool `json:"dpop_bound_access_tokens_required,omitempty"`
}

// ProtectedResourceMetadataOptions configures BuildProtectedResourceMetadata
// (RFC 9728 section 2, https://www.rfc-editor.org/rfc/rfc9728#section-2).
type ProtectedResourceMetadataOptions struct {
	// Resource is the protected resource identifier URL.
	Resource string
	// AuthorizationServers lists trusted AS issuer identifiers.
	AuthorizationServers []string
	// ScopesSupported lists scopes accepted by the resource.
	ScopesSupported []string
	// BearerMethodsSupported lists supported RFC 6750 bearer methods.
	BearerMethodsSupported []string
	// ResourceName is an optional display name.
	ResourceName string
	// ResourceDocumentation is an optional documentation URL.
	ResourceDocumentation string
	// WithDefaults populates default bearer methods ("header"), mTLS
	// certificate-bound support, asymmetric DPoP algorithms, and common RAR
	// types when the corresponding fields are left unset.
	WithDefaults bool
}

// NormalizeResourceIdentifier validates and normalizes an RFC 9728 protected
// resource identifier URL (RFC 9728 section 2 and section 3.1,
// https://www.rfc-editor.org/rfc/rfc9728#section-3.1).
// Rejects non-absolute URLs and fragment components, and strips a bare root "/".
func NormalizeResourceIdentifier(resource string) (string, error) {
	resource = strings.TrimSpace(resource)
	if resource == "" {
		return "", fmt.Errorf("oauth2: resource identifier is required")
	}
	u, err := url.Parse(resource)
	if err != nil {
		return "", fmt.Errorf("oauth2: resource identifier: %w", err)
	}
	if u.Scheme == "" || u.Host == "" || !u.IsAbs() {
		return "", fmt.Errorf("oauth2: resource identifier must be an absolute URL")
	}
	if u.Fragment != "" || strings.Contains(resource, "#") {
		return "", fmt.Errorf("oauth2: resource identifier must not include a fragment")
	}
	if u.Path == "/" {
		u.Path = ""
	}
	return u.String(), nil
}

// ProtectedResourceMetadataURL constructs the well-known metadata URL for
// resourceIdentifier by inserting /.well-known/<wellKnownSuffix> between the
// host and any path/query components (RFC 9728 section 3.1,
// https://www.rfc-editor.org/rfc/rfc9728#section-3.1).
//
// RFC 9728 section 3.1:
//
//	"If the resource identifier value contains a path or query component, any
//	terminating slash (/) following the host component MUST be removed before
//	inserting /.well-known/ and the well-known URI path suffix between the
//	host component and the path and/or query components."
//
// wellKnownSuffix defaults to DefaultProtectedResourceWellKnown.
func ProtectedResourceMetadataURL(resourceIdentifier, wellKnownSuffix string) (string, error) {
	resourceIdentifier, err := NormalizeResourceIdentifier(resourceIdentifier)
	if err != nil {
		return "", err
	}
	if wellKnownSuffix == "" {
		wellKnownSuffix = DefaultProtectedResourceWellKnown
	}
	wellKnownSuffix = strings.Trim(wellKnownSuffix, "/")

	u, err := url.Parse(resourceIdentifier)
	if err != nil {
		return "", fmt.Errorf("oauth2: resource identifier: %w", err)
	}
	path := strings.TrimPrefix(u.EscapedPath(), "/")
	u.Path = "/.well-known/" + wellKnownSuffix
	u.RawPath = ""
	if path != "" {
		u.Path += "/" + path
	}
	// Keep query from the resource identifier when present (RFC 9728 section 3.1).
	return u.String(), nil
}

// ResourceIdentifierFromMetadataRequest reverses ProtectedResourceMetadataURL,
// reconstructing the normalized resource identifier corresponding to an
// incoming metadata request URL (RFC 9728 section 3.1,
// https://www.rfc-editor.org/rfc/rfc9728#section-3.1).
func ResourceIdentifierFromMetadataRequest(requestURL, wellKnownSuffix string) (string, error) {
	if wellKnownSuffix == "" {
		wellKnownSuffix = DefaultProtectedResourceWellKnown
	}
	wellKnownSuffix = strings.Trim(wellKnownSuffix, "/")
	prefix := "/.well-known/" + wellKnownSuffix

	u, err := url.Parse(requestURL)
	if err != nil {
		return "", fmt.Errorf("oauth2: metadata URL: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("oauth2: metadata URL must be absolute")
	}
	path := u.EscapedPath()
	if path != prefix && !strings.HasPrefix(path, prefix+"/") {
		return "", fmt.Errorf("oauth2: metadata URL path must start with %s", prefix)
	}
	rest := strings.TrimPrefix(path, prefix)
	rest = strings.TrimPrefix(rest, "/")

	out := &url.URL{Scheme: u.Scheme, Host: u.Host, RawQuery: u.RawQuery}
	if rest != "" {
		out.Path = "/" + rest
	}
	return NormalizeResourceIdentifier(out.String())
}

// BuildProtectedResourceMetadata constructs a ProtectedResourceMetadata
// document from opts (RFC 9728 section 2, https://www.rfc-editor.org/rfc/rfc9728#section-2).
func BuildProtectedResourceMetadata(opts ProtectedResourceMetadataOptions) (ProtectedResourceMetadata, error) {
	resource, err := NormalizeResourceIdentifier(opts.Resource)
	if err != nil {
		return ProtectedResourceMetadata{}, err
	}
	meta := ProtectedResourceMetadata{
		Resource:               resource,
		AuthorizationServers:   append([]string(nil), opts.AuthorizationServers...),
		ScopesSupported:        append([]string(nil), opts.ScopesSupported...),
		BearerMethodsSupported: append([]string(nil), opts.BearerMethodsSupported...),
		ResourceName:           opts.ResourceName,
		ResourceDocumentation:  opts.ResourceDocumentation,
	}
	if opts.WithDefaults {
		if len(meta.BearerMethodsSupported) == 0 {
			meta.BearerMethodsSupported = []string{"header"}
		}
		meta.TLSClientCertificateBoundAccessTokens = true
		if len(meta.DPoPSigningAlgValuesSupported) == 0 {
			meta.DPoPSigningAlgValuesSupported = []string{
				"RS256", "RS384", "RS512",
				"ES256", "ES384", "ES512",
			}
		}
		if len(meta.AuthorizationDetailsTypesSupported) == 0 {
			meta.AuthorizationDetailsTypesSupported = []string{
				"payment_initiation",
				"account_information",
				"openid_credential",
			}
		}
	}
	return meta, nil
}

// ValidateProtectedResourceMetadata verifies that meta.Resource exactly matches
// expectedResource to prevent resource metadata spoofing.
//
// RFC 9728 section 3.3 (https://www.rfc-editor.org/rfc/rfc9728#section-3.3):
//
//	"The resource value returned MUST be identical to the protected resource's
//	resource identifier value into which the well-known URI path suffix was
//	inserted to create the URL used to retrieve the metadata. If these values
//	are not identical, the data contained in the response MUST NOT be used."
func ValidateProtectedResourceMetadata(meta ProtectedResourceMetadata, expectedResource string) error {
	expected, err := NormalizeResourceIdentifier(expectedResource)
	if err != nil {
		return err
	}
	got, err := NormalizeResourceIdentifier(meta.Resource)
	if err != nil {
		return fmt.Errorf("oauth2: metadata resource: %w", err)
	}
	if got != expected {
		return fmt.Errorf("oauth2: metadata resource %q does not match expected %q", got, expected)
	}
	return nil
}
