package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"go-auth/internal/oauth2"
)

// IssuersFile is the on-disk multi-issuer authorization server configuration
// schema loaded by [LoadIssuers] (see configs/issuers.example.json and
// ARCHITECTURE.md "Multi-issuer (hostname routing)").
type IssuersFile struct {
	Issuers []IssuerEntry `json:"issuers"`
}

// IssuerEntry defines a single hostname-routed authorization server issuer
// with inline static clients, signing keys, RFC 7591 registration policy
// (https://www.rfc-editor.org/rfc/rfc7591#section-3.1.1), and RFC 9728
// protected resource identifiers (https://www.rfc-editor.org/rfc/rfc9728).
type IssuerEntry struct {
	Issuer                         string        `json:"issuer"`
	Hosts                          []string      `json:"hosts"`
	Clients                        []ClientEntry `json:"clients"`
	Keys                           []KeyEntry    `json:"keys"`
	RegistrationOpen               *bool         `json:"registration_open,omitempty"`
	RegistrationInitialAccessToken string        `json:"registration_initial_access_token,omitempty"`
	ProtectedResources             []string      `json:"protected_resources,omitempty"`
}

// LoadedIssuer is a validated, normalized issuer configuration ready to be
// materialized into an isolated runtime issuer instance. Issuer is normalized
// per RFC 8414 section 2 (https://www.rfc-editor.org/rfc/rfc8414#section-2),
// and Hosts are lowercased for allowlist lookup.
type LoadedIssuer struct {
	Issuer                         string
	Hosts                          []string
	Clients                        []ClientEntry
	Keys                           []KeyEntry
	KeysBaseDir                    string
	RegistrationOpen               bool
	RegistrationInitialAccessToken string
	ProtectedResources             []string
}

// LoadIssuers reads, parses, and validates the multi-issuer JSON configuration
// file at path. It enforces RFC 8414 issuer normalization and rejects duplicate
// Host entries across issuers so hostname routing is unambiguous (see
// ARCHITECTURE.md "Multi-issuer (hostname routing)").
func LoadIssuers(path string) ([]LoadedIssuer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read issuers file: %w", err)
	}
	var file IssuersFile
	if err := json.Unmarshal(b, &file); err != nil {
		return nil, fmt.Errorf("parse issuers file: %w", err)
	}
	if len(file.Issuers) == 0 {
		return nil, fmt.Errorf("issuers file: at least one issuer is required")
	}
	baseDir := filepath.Dir(path)
	out := make([]LoadedIssuer, 0, len(file.Issuers))
	hostSeen := make(map[string]int)
	for i, entry := range file.Issuers {
		loaded, err := entry.validate(i, baseDir)
		if err != nil {
			return nil, err
		}
		for _, h := range loaded.Hosts {
			if prev, dup := hostSeen[h]; dup {
				return nil, fmt.Errorf("issuers[%d]: host %q already used by issuers[%d]", i, h, prev)
			}
			hostSeen[h] = i
		}
		out = append(out, loaded)
	}
	return out, nil
}

func (e *IssuerEntry) validate(index int, baseDir string) (LoadedIssuer, error) {
	label := fmt.Sprintf("issuers[%d]", index)
	if strings.TrimSpace(e.Issuer) == "" {
		return LoadedIssuer{}, fmt.Errorf("%s: issuer is required", label)
	}
	normalized, err := oauth2.NormalizeIssuer(e.Issuer)
	if err != nil {
		return LoadedIssuer{}, fmt.Errorf("%s: issuer: %w", label, err)
	}
	if len(e.Hosts) == 0 {
		return LoadedIssuer{}, fmt.Errorf("%s: at least one host is required", label)
	}
	hosts := make([]string, 0, len(e.Hosts))
	for j, raw := range e.Hosts {
		h := normalizeHost(raw)
		if h == "" {
			return LoadedIssuer{}, fmt.Errorf("%s: hosts[%d]: empty host", label, j)
		}
		hosts = append(hosts, h)
	}
	if len(e.Clients) == 0 {
		return LoadedIssuer{}, fmt.Errorf("%s: at least one client is required", label)
	}
	if len(e.Keys) == 0 {
		return LoadedIssuer{}, fmt.Errorf("%s: at least one key is required", label)
	}
	regOpen := true
	if e.RegistrationOpen != nil {
		regOpen = *e.RegistrationOpen
	}
	return LoadedIssuer{
		Issuer:                         normalized,
		Hosts:                          hosts,
		Clients:                        e.Clients,
		Keys:                           e.Keys,
		KeysBaseDir:                    baseDir,
		RegistrationOpen:               regOpen,
		RegistrationInitialAccessToken: strings.TrimSpace(e.RegistrationInitialAccessToken),
		ProtectedResources:             append([]string(nil), e.ProtectedResources...),
	}, nil
}

// LegacySingleIssuer builds a [LoadedIssuer] from the single-issuer CLI flags
// and separate clients/keys JSON files (see ARCHITECTURE.md "Extension
// points"). When issuerURL targets localhost or 127.0.0.1, both loopback host
// forms are added to the Host allowlist for local development convenience.
func LegacySingleIssuer(issuerURL, clientsFile, keysFile string, registrationOpen bool, registrationIAT string) (LoadedIssuer, error) {
	normalized, err := oauth2.NormalizeIssuer(issuerURL)
	if err != nil {
		return LoadedIssuer{}, fmt.Errorf("issuer: %w", err)
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return LoadedIssuer{}, fmt.Errorf("issuer url: %w", err)
	}
	host := normalizeHost(u.Host)
	if host == "" {
		return LoadedIssuer{}, fmt.Errorf("issuer: cannot derive host from %q", normalized)
	}

	clientBytes, err := os.ReadFile(clientsFile)
	if err != nil {
		return LoadedIssuer{}, fmt.Errorf("read clients file: %w", err)
	}
	var clientsFileDoc ClientsFile
	if err := json.Unmarshal(clientBytes, &clientsFileDoc); err != nil {
		return LoadedIssuer{}, fmt.Errorf("parse clients file: %w", err)
	}

	keyBytes, err := os.ReadFile(keysFile)
	if err != nil {
		return LoadedIssuer{}, fmt.Errorf("read keys file: %w", err)
	}
	var keysFileDoc KeysFile
	if err := json.Unmarshal(keyBytes, &keysFileDoc); err != nil {
		return LoadedIssuer{}, fmt.Errorf("parse keys file: %w", err)
	}

	hosts := []string{host}
	if strings.EqualFold(u.Hostname(), "localhost") {
		if ipHost := strings.Replace(host, "localhost", "127.0.0.1", 1); ipHost != host {
			hosts = append(hosts, ipHost)
		}
	}
	if strings.EqualFold(u.Hostname(), "127.0.0.1") {
		if lh := strings.Replace(host, "127.0.0.1", "localhost", 1); lh != host {
			hosts = append(hosts, lh)
		}
	}

	return LoadedIssuer{
		Issuer:                         normalized,
		Hosts:                          hosts,
		Clients:                        clientsFileDoc.Clients,
		Keys:                           keysFileDoc.Keys,
		KeysBaseDir:                    filepath.Dir(keysFile),
		RegistrationOpen:               registrationOpen,
		RegistrationInitialAccessToken: strings.TrimSpace(registrationIAT),
		ProtectedResources:             []string{"https://api.example.com"},
	}, nil
}

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}
