package jwa

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"fmt"

	"go-auth/internal/jws"
)

// RSASSA-PKCS1-v1_5 digital signature algorithms (RFC 7518 section 3.3,
// https://www.rfc-editor.org/rfc/rfc7518#section-3.3).
//
// RFC 7518 section 3.3:
//
//	"A key of size 2048 bits or larger MUST be used with these algorithms."
//
// All implementations are stateless and safe for concurrent use.
var (
	// RS256 implements RSASSA-PKCS1-v1_5 using SHA-256 (RFC 7518 section 3.3).
	RS256 jws.Algorithm = rsaPKCS1Alg{name: "RS256", hash: crypto.SHA256}

	// RS384 implements RSASSA-PKCS1-v1_5 using SHA-384 (RFC 7518 section 3.3).
	RS384 jws.Algorithm = rsaPKCS1Alg{name: "RS384", hash: crypto.SHA384}

	// RS512 implements RSASSA-PKCS1-v1_5 using SHA-512 (RFC 7518 section 3.3).
	RS512 jws.Algorithm = rsaPKCS1Alg{name: "RS512", hash: crypto.SHA512}
)

type rsaPKCS1Alg struct {
	name string
	hash crypto.Hash
}

func (a rsaPKCS1Alg) Name() string { return a.name }

func (a rsaPKCS1Alg) Sign(key any, signingInput []byte) ([]byte, error) {
	priv, err := rsaPrivate(key)
	if err != nil {
		return nil, err
	}
	h := a.hash.New()
	_, _ = h.Write(signingInput)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, a.hash, h.Sum(nil))
	if err != nil {
		return nil, fmt.Errorf("jwa: %s sign: %w", a.name, err)
	}
	return sig, nil
}

func (a rsaPKCS1Alg) Verify(key any, signingInput, signature []byte) error {
	pub, err := rsaPublic(key)
	if err != nil {
		return err
	}
	h := a.hash.New()
	_, _ = h.Write(signingInput)
	if err := rsa.VerifyPKCS1v15(pub, a.hash, h.Sum(nil), signature); err != nil {
		return jws.ErrInvalidSignature
	}
	return nil
}

func rsaPrivate(key any) (*rsa.PrivateKey, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil RSA private key", jws.ErrInvalidKey)
		}
		return k, nil
	default:
		return nil, fmt.Errorf("%w: RSA sign requires *rsa.PrivateKey", jws.ErrInvalidKey)
	}
}

func rsaPublic(key any) (*rsa.PublicKey, error) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil RSA public key", jws.ErrInvalidKey)
		}
		return k, nil
	case *rsa.PrivateKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil RSA private key", jws.ErrInvalidKey)
		}
		return &k.PublicKey, nil
	default:
		return nil, fmt.Errorf("%w: RSA verify requires *rsa.PublicKey or *rsa.PrivateKey", jws.ErrInvalidKey)
	}
}
