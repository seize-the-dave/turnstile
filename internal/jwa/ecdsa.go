package jwa

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"math/big"

	"go-auth/internal/jws"
)

// ECDSA digital signature algorithms (RFC 7518 section 3.4,
// https://www.rfc-editor.org/rfc/rfc7518#section-3.4).
//
// Unlike Go's crypto/ecdsa ASN.1 DER encoding, JWS ECDSA signatures are
// fixed-width big-endian R||S octet sequences with leading zeros preserved:
//
//	"The octet sequence representations MUST NOT be shortened to omit any
//	leading zero octets contained in the values."
//
// All implementations are stateless and safe for concurrent use.
var (
	// ES256 implements ECDSA using P-256 and SHA-256 (64-octet R||S signature,
	// RFC 7518 section 3.4).
	ES256 jws.Algorithm = ecdsaAlg{name: "ES256", hash: crypto.SHA256, curve: elliptic.P256(), keyBytes: 32}

	// ES384 implements ECDSA using P-384 and SHA-384 (96-octet R||S signature,
	// RFC 7518 section 3.4).
	ES384 jws.Algorithm = ecdsaAlg{name: "ES384", hash: crypto.SHA384, curve: elliptic.P384(), keyBytes: 48}

	// ES512 implements ECDSA using P-521 and SHA-512 (132-octet R||S signature,
	// RFC 7518 section 3.4).
	ES512 jws.Algorithm = ecdsaAlg{name: "ES512", hash: crypto.SHA512, curve: elliptic.P521(), keyBytes: 66}
)

type ecdsaAlg struct {
	name     string
	hash     crypto.Hash
	curve    elliptic.Curve
	keyBytes int
}

func (a ecdsaAlg) Name() string { return a.name }

func (a ecdsaAlg) Sign(key any, signingInput []byte) ([]byte, error) {
	priv, err := ecdsaPrivate(key)
	if err != nil {
		return nil, err
	}
	// RFC 7518 section 3.4 / RFC 8725 section 3.1: enforce exact curve pairing
	// so a key generated for one curve cannot be misused with another algorithm.
	if priv.Curve != a.curve {
		return nil, fmt.Errorf("%w: ECDSA key curve mismatch for %s", jws.ErrInvalidKey, a.name)
	}
	h := a.hash.New()
	_, _ = h.Write(signingInput)
	r, s, err := ecdsa.Sign(rand.Reader, priv, h.Sum(nil))
	if err != nil {
		return nil, fmt.Errorf("jwa: %s sign: %w", a.name, err)
	}
	return encodeECDSARS(r, s, a.keyBytes), nil
}

func (a ecdsaAlg) Verify(key any, signingInput, signature []byte) error {
	pub, err := ecdsaPublic(key)
	if err != nil {
		return err
	}
	// RFC 7518 section 3.4 / RFC 8725 section 3.1: enforce exact curve pairing
	// before signature verification to prevent key/algorithm confusion.
	if pub.Curve != a.curve {
		return fmt.Errorf("%w: ECDSA key curve mismatch for %s", jws.ErrInvalidKey, a.name)
	}
	// RFC 7518 section 3.4 (https://www.rfc-editor.org/rfc/rfc7518#section-3.4):
	// "The JWS Signature value MUST be a 64-octet sequence. If it is not a
	// 64-octet sequence, the validation has failed." (Applies analogously to
	// 96 octets for ES384 and 132 octets for ES512.)
	if len(signature) != 2*a.keyBytes {
		return jws.ErrInvalidSignature
	}
	r := new(big.Int).SetBytes(signature[:a.keyBytes])
	s := new(big.Int).SetBytes(signature[a.keyBytes:])
	h := a.hash.New()
	_, _ = h.Write(signingInput)
	if !ecdsa.Verify(pub, h.Sum(nil), r, s) {
		return jws.ErrInvalidSignature
	}
	return nil
}

func encodeECDSARS(r, s *big.Int, size int) []byte {
	out := make([]byte, 2*size)
	rb := r.Bytes()
	sb := s.Bytes()
	copy(out[size-len(rb):size], rb)
	copy(out[2*size-len(sb):], sb)
	return out
}

func ecdsaPrivate(key any) (*ecdsa.PrivateKey, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil ECDSA private key", jws.ErrInvalidKey)
		}
		return k, nil
	default:
		return nil, fmt.Errorf("%w: ECDSA sign requires *ecdsa.PrivateKey", jws.ErrInvalidKey)
	}
}

func ecdsaPublic(key any) (*ecdsa.PublicKey, error) {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil ECDSA public key", jws.ErrInvalidKey)
		}
		return k, nil
	case *ecdsa.PrivateKey:
		if k == nil {
			return nil, fmt.Errorf("%w: nil ECDSA private key", jws.ErrInvalidKey)
		}
		return &k.PublicKey, nil
	default:
		return nil, fmt.Errorf("%w: ECDSA verify requires *ecdsa.PublicKey or *ecdsa.PrivateKey", jws.ErrInvalidKey)
	}
}
