package jwe

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"fmt"
	"hash"
)

// Key management algorithm identifiers ("alg" header parameter for JWE,
// RFC 7518 section 4, https://www.rfc-editor.org/rfc/rfc7518#section-4).
const (
	// AlgRSAOAEP identifies RSAES OAEP using SHA-1 and MGF1 with SHA-1
	// (RFC 7518 section 4.3, https://www.rfc-editor.org/rfc/rfc7518#section-4.3).
	AlgRSAOAEP = "RSA-OAEP"

	// AlgRSAOAEP256 identifies RSAES OAEP using SHA-256 and MGF1 with SHA-256
	// (RFC 7518 section 4.3, https://www.rfc-editor.org/rfc/rfc7518#section-4.3).
	AlgRSAOAEP256 = "RSA-OAEP-256"

	// AlgDir identifies direct encryption with a shared symmetric key
	// (RFC 7518 section 4.5, https://www.rfc-editor.org/rfc/rfc7518#section-4.5):
	//
	//	"In this case, the shared symmetric key is used directly as the
	//	Content Encryption Key (CEK) value for the \"enc\" algorithm. An empty
	//	octet sequence is used as the JWE Encrypted Key value."
	AlgDir = "dir"
)

func wrapKey(alg string, cek []byte, key any) ([]byte, error) {
	switch alg {
	case AlgDir:
		if len(cek) == 0 {
			return nil, fmt.Errorf("%w: empty CEK for dir", ErrInvalidKey)
		}
		return nil, nil
	case AlgRSAOAEP:
		return rsaOAEPWrap(cek, key, sha1.New)
	case AlgRSAOAEP256:
		return rsaOAEPWrap(cek, key, sha256.New)
	default:
		return nil, fmt.Errorf("%w: alg %q", ErrAlgorithm, alg)
	}
}

func unwrapKey(alg string, encryptedKey []byte, key any, cekLen int) ([]byte, error) {
	switch alg {
	case AlgDir:
		// RFC 7518 section 4.5 (https://www.rfc-editor.org/rfc/rfc7518#section-4.5):
		// direct encryption requires an empty JWE Encrypted Key; reject non-empty values.
		if len(encryptedKey) != 0 {
			return nil, fmt.Errorf("%w: dir must have empty encrypted key", ErrDecrypt)
		}
		cek, err := octets(key)
		if err != nil {
			return nil, err
		}
		if len(cek) != cekLen {
			return nil, fmt.Errorf("%w: dir key length %d want %d", ErrInvalidKey, len(cek), cekLen)
		}
		out := make([]byte, len(cek))
		copy(out, cek)
		return out, nil
	case AlgRSAOAEP:
		return rsaOAEPUnwrap(encryptedKey, key, sha1.New)
	case AlgRSAOAEP256:
		return rsaOAEPUnwrap(encryptedKey, key, sha256.New)
	default:
		return nil, fmt.Errorf("%w: alg %q", ErrAlgorithm, alg)
	}
}

func rsaOAEPWrap(cek []byte, key any, newHash func() hash.Hash) ([]byte, error) {
	pub, err := rsaPublic(key)
	if err != nil {
		return nil, err
	}
	out, err := rsa.EncryptOAEP(newHash(), rand.Reader, pub, cek, nil)
	if err != nil {
		return nil, fmt.Errorf("jwe: RSA-OAEP wrap: %w", err)
	}
	return out, nil
}

func rsaOAEPUnwrap(encryptedKey []byte, key any, newHash func() hash.Hash) ([]byte, error) {
	priv, err := rsaPrivate(key)
	if err != nil {
		return nil, err
	}
	out, err := rsa.DecryptOAEP(newHash(), rand.Reader, priv, encryptedKey, nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	return out, nil
}

func rsaPublic(key any) (*rsa.PublicKey, error) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil RSA public key", ErrInvalidKey)
		}
		return k, nil
	case *rsa.PrivateKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil RSA private key", ErrInvalidKey)
		}
		return &k.PublicKey, nil
	default:
		return nil, fmt.Errorf("%w: want *rsa.PublicKey, got %T", ErrInvalidKey, key)
	}
}

func rsaPrivate(key any) (*rsa.PrivateKey, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil RSA private key", ErrInvalidKey)
		}
		return k, nil
	default:
		return nil, fmt.Errorf("%w: want *rsa.PrivateKey, got %T", ErrInvalidKey, key)
	}
}

func octets(key any) ([]byte, error) {
	switch k := key.(type) {
	case []byte:
		if len(k) == 0 {
			return nil, fmt.Errorf("%w: empty octet key", ErrInvalidKey)
		}
		return k, nil
	default:
		return nil, fmt.Errorf("%w: want []byte for dir, got %T", ErrInvalidKey, key)
	}
}
