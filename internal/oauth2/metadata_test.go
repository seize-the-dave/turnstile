package oauth2_test

import (
	"testing"

	"go-auth/internal/oauth2"
)

func TestNormalizeIssuer(t *testing.T) {
	t.Parallel()
	got, err := oauth2.NormalizeIssuer("https://as.example.com/")
	if err != nil || got != "https://as.example.com" {
		t.Fatalf("got %q err=%v", got, err)
	}
	if _, err := oauth2.NormalizeIssuer("https://as.example.com?x=1"); err == nil {
		t.Fatal("expected query rejection")
	}
	if _, err := oauth2.NormalizeIssuer("https://as.example.com#frag"); err == nil {
		t.Fatal("expected fragment rejection")
	}
	if _, err := oauth2.NormalizeIssuer("not-a-url"); err == nil {
		t.Fatal("expected absolute URL")
	}
}

func TestBuildAuthorizationServerMetadata(t *testing.T) {
	t.Parallel()
	m := oauth2.BuildAuthorizationServerMetadata("https://as.example.com")
	if m.Issuer != "https://as.example.com" {
		t.Fatalf("issuer %q", m.Issuer)
	}
	if m.AuthorizationEndpoint != "https://as.example.com/authorize" {
		t.Fatalf("authorize %q", m.AuthorizationEndpoint)
	}
	if m.RevocationEndpoint != "https://as.example.com/revoke" {
		t.Fatalf("revoke %q", m.RevocationEndpoint)
	}
	if m.IntrospectionEndpoint != "https://as.example.com/introspect" {
		t.Fatalf("introspect %q", m.IntrospectionEndpoint)
	}
	if m.RegistrationEndpoint != "https://as.example.com/register" {
		t.Fatalf("registration %q", m.RegistrationEndpoint)
	}
	if m.BackchannelAuthenticationEndpoint != "https://as.example.com/bc_authorize" {
		t.Fatalf("ciba %q", m.BackchannelAuthenticationEndpoint)
	}
	if len(m.BackchannelAuthenticationRequestSigningAlgValuesSupported) == 0 {
		t.Fatal("expected backchannel_authentication_request_signing_alg_values_supported")
	}
	if m.JWKSURI != "https://as.example.com/.well-known/jwks.json" {
		t.Fatalf("jwks_uri %q", m.JWKSURI)
	}
	if !m.AuthorizationResponseIssParameterSupported {
		t.Fatal("expected authorization_response_iss_parameter_supported")
	}
}

func TestBuildOpenIDProviderMetadata(t *testing.T) {
	t.Parallel()
	m := oauth2.BuildOpenIDProviderMetadata("https://op.example.com/", nil)
	if m.Issuer != "https://op.example.com" {
		t.Fatalf("issuer %q", m.Issuer)
	}
	if m.UserInfoEndpoint != "https://op.example.com/userinfo" {
		t.Fatalf("userinfo %q", m.UserInfoEndpoint)
	}
	if m.EndSessionEndpoint != "https://op.example.com/logout" {
		t.Fatalf("end_session %q", m.EndSessionEndpoint)
	}
	if !m.FrontChannelLogoutSupported || !m.FrontChannelLogoutSessionSupported {
		t.Fatal("expected frontchannel logout discovery flags")
	}
	if m.JWKSURI != "https://op.example.com/.well-known/jwks.json" {
		t.Fatalf("jwks_uri %q", m.JWKSURI)
	}
	if len(m.SubjectTypesSupported) != 1 || m.SubjectTypesSupported[0] != "public" {
		t.Fatalf("subject_types %v", m.SubjectTypesSupported)
	}
	if len(m.IDTokenSigningAlgValuesSupported) == 0 || m.IDTokenSigningAlgValuesSupported[0] != "RS256" {
		t.Fatalf("id_token_signing_alg %v", m.IDTokenSigningAlgValuesSupported)
	}
	hasOpenID := false
	for _, s := range m.ScopesSupported {
		if s == oauth2.ScopeOpenID {
			hasOpenID = true
			break
		}
	}
	if !hasOpenID {
		t.Fatalf("scopes_supported missing openid: %v", m.ScopesSupported)
	}
	// Advertise grant_types explicitly so clients do not assume implicit (OIDC Discovery default).
	hasImplicit := false
	for _, g := range m.GrantTypesSupported {
		if g == "implicit" {
			hasImplicit = true
		}
	}
	if hasImplicit || len(m.GrantTypesSupported) == 0 {
		t.Fatalf("grant_types %v", m.GrantTypesSupported)
	}
	if len(m.ResponseModesSupported) != 1 || m.ResponseModesSupported[0] != "query" {
		t.Fatalf("response_modes %v", m.ResponseModesSupported)
	}
	if m.RevocationEndpoint == "" || m.IntrospectionEndpoint == "" || m.PushedAuthorizationRequestEndpoint == "" {
		t.Fatalf("missing RFC 8414 cross-link endpoints: %+v", m)
	}
	if !m.RequestParameterSupported || !m.RequestURIParameterSupported || m.RequireRequestURIRegistration {
		t.Fatalf("request object flags %+v", m)
	}
}
