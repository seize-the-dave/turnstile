package config

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go-auth/internal/jwa"
)

// KeysFile is the on-disk JSON schema for authorization server JWS signing
// keys loaded by [LoadKeySet] (see configs/keys.example.json).
type KeysFile struct {
	Keys []KeyEntry `json:"keys"`
}

// KeyEntry describes a single asymmetric signing/verification key in a keys or
// issuers file. Keys map to RFC 7517 JWK (https://www.rfc-editor.org/rfc/rfc7517)
// and RFC 7518 JWA (https://www.rfc-editor.org/rfc/rfc7518) signing algorithms
// (RS256/RS384/RS512 for RSA, ES256/ES384/ES512 for ECDSA). Exactly one of
// PrivateKeyPEM or PrivateKeyFile must be set; Use defaults to "sig" and only
// signature keys are accepted.
type KeyEntry struct {
	Kid            string `json:"kid"`
	Alg            string `json:"alg"`
	Use            string `json:"use,omitempty"`
	PrivateKeyPEM  string `json:"private_key_pem,omitempty"`
	PrivateKeyFile string `json:"private_key_file,omitempty"`
	Active         bool   `json:"active,omitempty"`
}

// LoadKeySet reads a JSON [KeysFile] from path and loads its PEM-encoded
// PKCS#8, PKCS#1, or SEC 1 EC private keys into a [*jwa.KeySet]. Relative
// private_key_file paths are resolved against the directory containing path.
func LoadKeySet(path string) (*jwa.KeySet, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read keys file: %w", err)
	}
	var file KeysFile
	if err := json.Unmarshal(b, &file); err != nil {
		return nil, fmt.Errorf("parse keys file: %w", err)
	}
	if len(file.Keys) == 0 {
		return nil, fmt.Errorf("keys file: at least one key is required")
	}
	baseDir := filepath.Dir(path)
	return BuildKeySet(file.Keys, baseDir, "keys")
}

// BuildKeySet constructs a [*jwa.KeySet] from inline [KeyEntry] records,
// resolving relative private_key_file paths against baseDir. It rejects
// duplicate kid values, mismatched key-type/algorithm pairs (preventing
// RFC 8725 algorithm confusion, https://www.rfc-editor.org/rfc/rfc8725), and
// multiple active signing keys.
func BuildKeySet(entries []KeyEntry, baseDir, label string) (*jwa.KeySet, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("%s: at least one key is required", label)
	}
	ks := jwa.NewKeySet()
	var activeKid string
	seen := make(map[string]struct{}, len(entries))
	for i, entry := range entries {
		key, err := entry.toKey(baseDir)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", label, i, err)
		}
		if _, dup := seen[key.ID]; dup {
			return nil, fmt.Errorf("%s[%d]: duplicate kid %q", label, i, key.ID)
		}
		seen[key.ID] = struct{}{}
		if err := ks.Add(key); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", label, i, err)
		}
		if entry.Active {
			if activeKid != "" {
				return nil, fmt.Errorf("%s[%d]: multiple active keys", label, i)
			}
			activeKid = key.ID
		}
	}
	if activeKid != "" {
		if err := ks.UseSigningKey(activeKid); err != nil {
			return nil, err
		}
	}
	return ks, nil
}

func (e *KeyEntry) toKey(baseDir string) (jwa.Key, error) {
	if e.Kid == "" {
		return jwa.Key{}, fmt.Errorf("kid is required")
	}
	if e.Alg == "" {
		return jwa.Key{}, fmt.Errorf("alg is required")
	}
	if e.Use != "" && e.Use != "sig" {
		return jwa.Key{}, fmt.Errorf("unsupported use %q (only sig)", e.Use)
	}
	pemBytes, err := e.pemMaterial(baseDir)
	if err != nil {
		return jwa.Key{}, err
	}
	priv, err := parsePrivateKeyPEM(pemBytes)
	if err != nil {
		return jwa.Key{}, err
	}
	if err := validateKeyAlg(priv, e.Alg); err != nil {
		return jwa.Key{}, err
	}
	return jwa.Key{
		ID:        e.Kid,
		Algorithm: e.Alg,
		Private:   priv,
	}, nil
}

func (e *KeyEntry) pemMaterial(baseDir string) ([]byte, error) {
	switch {
	case e.PrivateKeyPEM != "" && e.PrivateKeyFile != "":
		return nil, fmt.Errorf("set only one of private_key_pem or private_key_file")
	case e.PrivateKeyPEM != "":
		return []byte(e.PrivateKeyPEM), nil
	case e.PrivateKeyFile != "":
		path := e.PrivateKeyFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(baseDir, path)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read private_key_file: %w", err)
		}
		return b, nil
	default:
		return nil, fmt.Errorf("private_key_pem or private_key_file is required")
	}
}

func parsePrivateKeyPEM(pemBytes []byte) (any, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM: no block found")
	}
	switch block.Type {
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8: %w", err)
		}
		switch key.(type) {
		case *rsa.PrivateKey, *ecdsa.PrivateKey:
			return key, nil
		default:
			return nil, fmt.Errorf("unsupported PKCS#8 key type %T", key)
		}
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#1: %w", err)
		}
		return key, nil
	case "EC PRIVATE KEY":
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse EC: %w", err)
		}
		return key, nil
	default:
		return nil, fmt.Errorf("unsupported PEM type %q", block.Type)
	}
}

func validateKeyAlg(priv any, alg string) error {
	alg = strings.TrimSpace(alg)
	switch priv.(type) {
	case *rsa.PrivateKey:
		switch alg {
		case "RS256", "RS384", "RS512":
			return nil
		default:
			return fmt.Errorf("RSA key incompatible with alg %q", alg)
		}
	case *ecdsa.PrivateKey:
		switch alg {
		case "ES256", "ES384", "ES512":
			return nil
		default:
			return fmt.Errorf("ECDSA key incompatible with alg %q", alg)
		}
	default:
		return fmt.Errorf("unsupported key type %T", priv)
	}
}
