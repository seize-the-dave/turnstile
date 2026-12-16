package issuer

import (
	"fmt"
	"strings"

	"go-auth/internal/config"
	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
)

// Registry maps normalized (lower-case, trimmed) HTTP Host header values to
// isolated issuer instances for multi-tenant hostname routing (see
// ARCHITECTURE.md).
//
// Invariants:
//   - Each registered host maps to exactly one non-nil *Instance; duplicate
//     host registrations are rejected to prevent tenant ambiguity.
//
// Concurrency: Registry is safe for concurrent read access via ByHost once
// populated (e.g. via LoadRegistry). RegisterHost mutates the internal map
// without synchronization and must only be called during initialization or
// single-threaded test setup.
type Registry struct {
	byHost map[string]*Instance
}

// LoadRegistry constructs a Registry from validated issuer configuration
// entries, building isolated client stores, key sets, registration policies
// (RFC 7591 section 3.1.1, https://www.rfc-editor.org/rfc/rfc7591#section-3.1.1),
// and protected resource metadata (RFC 9728,
// https://www.rfc-editor.org/rfc/rfc9728) for each issuer (see ARCHITECTURE.md).
//
// It returns an error if entries is empty, if any issuer has invalid clients,
// keys, or registration policy, or if two entries claim the same HTTP Host.
func LoadRegistry(entries []config.LoadedIssuer, inst *telemetry.Instrumentation) (*Registry, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("issuer registry: at least one issuer is required")
	}
	reg := &Registry{byHost: make(map[string]*Instance)}
	for i, entry := range entries {
		label := fmt.Sprintf("issuers[%d]", i)
		clientStore, err := config.BuildClientStore(entry.Clients, label+".clients")
		if err != nil {
			return nil, err
		}
		keySet, err := config.BuildKeySet(entry.Keys, entry.KeysBaseDir, label+".keys")
		if err != nil {
			return nil, err
		}
		regPolicy := oauth2.RegistrationPolicy{RequireInitialAccessToken: !entry.RegistrationOpen}
		if tok := entry.RegistrationInitialAccessToken; tok != "" {
			regPolicy.InitialAccessTokenHashes = [][]byte{oauth2.HashToken(tok)}
			if !entry.RegistrationOpen {
				regPolicy.RequireInitialAccessToken = true
			}
		}
		// Security invariant (RFC 7591 section 3.1.1,
		// https://www.rfc-editor.org/rfc/rfc7591#section-3.1.1): closed registration
		// must have at least one initial access token configured so registration is
		// not accidentally unauthenticated or permanently bricked (paraphrase).
		if regPolicy.RequireInitialAccessToken && len(regPolicy.InitialAccessTokenHashes) == 0 {
			return nil, fmt.Errorf("%s: registration requires an initial access token or registration_open=true", label)
		}

		protected := append([]string{entry.Issuer}, entry.ProtectedResources...)
		demoResource, err := oauth2.BuildProtectedResourceMetadata(oauth2.ProtectedResourceMetadataOptions{
			Resource:             entry.Issuer,
			AuthorizationServers: []string{entry.Issuer},
			ScopesSupported:      []string{oauth2.ScopeOpenID, "profile", "email"},
			ResourceName:         "Turnstile demo API",
			WithDefaults:         true,
		})
		if err != nil {
			return nil, fmt.Errorf("%s: protected resource metadata: %w", label, err)
		}

		instance, err := NewInstance(BuildOptions{
			Issuer:                    entry.Issuer,
			ClientStore:               clientStore,
			Keys:                      keySet,
			Config:                    oauth2.DefaultConfig(),
			RegistrationPolicy:        regPolicy,
			ProtectedResources:        protected,
			ProtectedResourceMetadata: []oauth2.ProtectedResourceMetadata{demoResource},
			Instrument:                inst,
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		// Security invariant (ARCHITECTURE.md): each Host header value must map to
		// at most one issuer to prevent cross-tenant routing ambiguity.
		for _, host := range entry.Hosts {
			norm := strings.ToLower(strings.TrimSpace(host))
			if _, dup := reg.byHost[norm]; dup {
				return nil, fmt.Errorf("%s: duplicate host %q", label, norm)
			}
			reg.byHost[norm] = instance
		}
	}
	return reg, nil
}

// ByHost returns the isolated issuer Instance associated with the given HTTP
// Host header value (matched case-insensitively after trimming whitespace), or
// (nil, false) if r is nil or the host is not allowlisted (see ARCHITECTURE.md).
//
// Safe for concurrent use once Registry construction is complete.
func (r *Registry) ByHost(host string) (*Instance, bool) {
	if r == nil {
		return nil, false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	inst, ok := r.byHost[host]
	return inst, ok
}

// RegisterHost adds a normalized host-to-instance mapping to r, returning an
// error if r is nil, host is empty, inst is nil, or host is already registered.
// Intended for initialization and test setup; not safe for concurrent use with
// ByHost.
func (r *Registry) RegisterHost(host string, inst *Instance) error {
	if r == nil {
		return fmt.Errorf("registry is nil")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return fmt.Errorf("empty host")
	}
	if inst == nil {
		return fmt.Errorf("nil instance")
	}
	if _, exists := r.byHost[host]; exists {
		return fmt.Errorf("host %q already registered", host)
	}
	r.byHost[host] = inst
	return nil
}

// NewEmptyRegistry returns an initialized Registry with no host mappings.
func NewEmptyRegistry() *Registry {
	return &Registry{byHost: make(map[string]*Instance)}
}

// MustRegistry constructs a Registry containing a single host mapping and
// panics if registration fails. Intended for tests.
func MustRegistry(host string, inst *Instance) *Registry {
	reg := NewEmptyRegistry()
	if err := reg.RegisterHost(host, inst); err != nil {
		panic(err)
	}
	return reg
}
