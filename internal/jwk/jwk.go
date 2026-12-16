// Package jwk implements JSON Web Key (JWK) and JWK Set representation
// (RFC 7517), JWK Thumbprints (RFC 7638), and JWK Thumbprint URIs (RFC 9278).
//
// Standards implemented:
//   - RFC 7517: JSON Web Key (JWK) (https://www.rfc-editor.org/rfc/rfc7517)
//   - RFC 7518 section 6: Cryptographic Algorithms for Keys (https://www.rfc-editor.org/rfc/rfc7518#section-6)
//   - RFC 7638: JSON Web Key (JWK) Thumbprint (https://www.rfc-editor.org/rfc/rfc7638)
//   - RFC 9278: JWK Thumbprint URI (https://www.rfc-editor.org/rfc/rfc9278)
package jwk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
)

// Key is a public JSON Web Key (RFC 7517 section 4,
// https://www.rfc-editor.org/rfc/rfc7517#section-4).
//
// Private key parameters ("d", "p", "q", etc.) are deliberately omitted so Key
// values are safe for JWKS publication. RFC 7517 section 4.1:
//
//	"The \"kty\" value is a case-sensitive string. This member MUST be
//	present in a JWK."
type Key struct {
	KeyType   string `json:"kty"`
	Use       string `json:"use,omitempty"`
	KeyID     string `json:"kid,omitempty"`
	Algorithm string `json:"alg,omitempty"`

	// RSA public key parameters (RFC 7518 section 6.3.1,
	// https://www.rfc-editor.org/rfc/rfc7518#section-6.3.1).
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`

	// Elliptic Curve public key parameters (RFC 7518 section 6.2.1,
	// https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1).
	Curve string `json:"crv,omitempty"`
	X     string `json:"x,omitempty"`
	Y     string `json:"y,omitempty"`

	// Symmetric key parameter (RFC 7518 section 6.4.1,
	// https://www.rfc-editor.org/rfc/rfc7518#section-6.4.1); used only for
	// computing RFC 7638 thumbprints of "oct" keys and never published in a JWKS.
	OctKey string `json:"k,omitempty"`
}

// Set is a JWK Set containing an array of public JWKs (RFC 7517 section 5,
// https://www.rfc-editor.org/rfc/rfc7517#section-5).
//
// RFC 7517 section 5:
//
//	"A JWK Set is a JSON object that represents a set of JWKs. The JSON object
//	MUST have a \"keys\" member, with its value being an array of JWKs."
type Set struct {
	Keys []Key `json:"keys"`
}

// FromRSAPublic builds a public RSA JWK from pub with optional kid, alg, and
// use metadata (RFC 7517 section 4; RFC 7518 section 6.3.1,
// https://www.rfc-editor.org/rfc/rfc7518#section-6.3.1).
//
// Modulus ("n") and public exponent ("e") are encoded as unpadded base64url
// big-endian unsigned integers (Base64urlUInt). Returns an error if pub or
// pub.N is nil. Safe for concurrent use.
func FromRSAPublic(pub *rsa.PublicKey, kid, alg, use string) (Key, error) {
	if pub == nil || pub.N == nil {
		return Key{}, fmt.Errorf("jwk: nil RSA public key")
	}
	return Key{
		KeyType:   "RSA",
		Use:       use,
		KeyID:     kid,
		Algorithm: alg,
		N:         encodeBigInt(pub.N),
		E:         encodeBigInt(big.NewInt(int64(pub.E))),
	}, nil
}

// FromECDSAPublic builds a public Elliptic Curve JWK from pub with optional
// kid, alg, and use metadata (RFC 7517 section 4; RFC 7518 section 6.2.1,
// https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1).
//
// Coordinates "x" and "y" are zero-padded to the full curve coordinate byte
// length (32 for P-256, 48 for P-384, 66 for P-521) before base64url encoding,
// as required by RFC 7518 sections 6.2.1.2–6.2.1.3. Returns an error if pub,
// pub.X, or pub.Y is nil, or if pub.Curve is unsupported. Safe for concurrent use.
func FromECDSAPublic(pub *ecdsa.PublicKey, kid, alg, use string) (Key, error) {
	if pub == nil || pub.X == nil || pub.Y == nil {
		return Key{}, fmt.Errorf("jwk: nil ECDSA public key")
	}
	crv, size, err := curveName(pub.Curve)
	if err != nil {
		return Key{}, err
	}
	return Key{
		KeyType:   "EC",
		Use:       use,
		KeyID:     kid,
		Algorithm: alg,
		Curve:     crv,
		X:         encodeFixed(pub.X, size),
		Y:         encodeFixed(pub.Y, size),
	}, nil
}

// FromPublic builds a public JWK from an *rsa.PublicKey, *ecdsa.PublicKey,
// *rsa.PrivateKey, or *ecdsa.PrivateKey (extracting only the public half)
// (RFC 7517 section 4, https://www.rfc-editor.org/rfc/rfc7517#section-4).
//
// Returns an error for unsupported or nil key types. Safe for concurrent use.
func FromPublic(pub any, kid, alg, use string) (Key, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return FromRSAPublic(k, kid, alg, use)
	case *ecdsa.PublicKey:
		return FromECDSAPublic(k, kid, alg, use)
	case *rsa.PrivateKey:
		return FromRSAPublic(&k.PublicKey, kid, alg, use)
	case *ecdsa.PrivateKey:
		return FromECDSAPublic(&k.PublicKey, kid, alg, use)
	default:
		return Key{}, fmt.Errorf("jwk: unsupported public key type %T", pub)
	}
}

func curveName(c elliptic.Curve) (string, int, error) {
	switch c {
	case elliptic.P256():
		return "P-256", 32, nil
	case elliptic.P384():
		return "P-384", 48, nil
	case elliptic.P521():
		return "P-521", 66, nil
	default:
		return "", 0, fmt.Errorf("jwk: unsupported curve %s", c.Params().Name)
	}
}

func encodeBigInt(z *big.Int) string {
	if z == nil {
		return ""
	}
	b := z.Bytes()
	if len(b) == 0 {
		b = []byte{0}
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func encodeFixed(z *big.Int, size int) string {
	b := z.Bytes()
	if len(b) > size {
		b = b[len(b)-size:]
	}
	if len(b) < size {
		padded := make([]byte, size)
		copy(padded[size-len(b):], b)
		b = padded
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
