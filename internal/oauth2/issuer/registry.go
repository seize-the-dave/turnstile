package issuer

import (
	"fmt"
	"strings"

	"go-auth/internal/config"
	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
)

// Registry maps HTTP Host values to isolated issuer instances.
type Registry struct {
	byHost map[string]*Instance
}

// LoadRegistry builds instances from loaded issuer configuration.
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

// ByHost returns the issuer instance for an HTTP Host header value.
func (r *Registry) ByHost(host string) (*Instance, bool) {
	if r == nil {
		return nil, false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	inst, ok := r.byHost[host]
	return inst, ok
}

// RegisterHost adds a host mapping (for tests).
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

// NewEmptyRegistry returns an empty host registry.
func NewEmptyRegistry() *Registry {
	return &Registry{byHost: make(map[string]*Instance)}
}

// MustRegistry builds a registry from instances or panics (tests).
func MustRegistry(host string, inst *Instance) *Registry {
	reg := NewEmptyRegistry()
	if err := reg.RegisterHost(host, inst); err != nil {
		panic(err)
	}
	return reg
}