// Package jwe implements JSON Web Encryption (JWE) compact serialization
// (RFC 7516) with AES-GCM content encryption and RSA-OAEP / direct key
// management algorithms (RFC 7518).
//
// Standards implemented:
//   - RFC 7516: JSON Web Encryption (JWE) (https://www.rfc-editor.org/rfc/rfc7516)
//   - RFC 7518: JSON Web Algorithms (JWA) (https://www.rfc-editor.org/rfc/rfc7518)
//   - RFC 8725: JSON Web Token Best Current Practices (https://www.rfc-editor.org/rfc/rfc8725)
//
// # Security notes
//
//   - Compression ("zip" header parameter, RFC 7516 section 4.1.3) is
//     intentionally not supported per RFC 8725 section 3.6 to avoid
//     compression-oracle plaintext leakage.
//   - Only AEAD content encryption algorithms (A128GCM, A192GCM, A256GCM) are
//     implemented, with fresh 96-bit random IVs and 128-bit authentication tags.
package jwe

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
)

// Encrypt builds a JWE Compact Serialization token over plaintext
// (RFC 7516 section 5.1, https://www.rfc-editor.org/rfc/rfc7516#section-5.1).
//
// header.Algorithm ("alg") and header.Encryption ("enc") select key management
// and authenticated content encryption. For [AlgDir], key must be the raw CEK
// ([]byte) matching the "enc" key length. For [AlgRSAOAEP] and [AlgRSAOAEP256],
// key must be an *rsa.PublicKey (or *rsa.PrivateKey, whose public half is used)
// and a fresh random CEK is generated per message.
//
// Plaintext compression ("zip") is deliberately omitted per RFC 8725 section 3.6
// (https://www.rfc-editor.org/rfc/rfc8725#section-3.6):
//
//	"Compression of data SHOULD NOT be done before encryption, because such
//	compressed data often reveals information about the plaintext."
//
// Returns [ErrInvalidHeader], [ErrAlgorithm], or [ErrInvalidKey] on invalid
// inputs. Safe for concurrent use.
func Encrypt(header Header, plaintext []byte, key any) (string, error) {
	if header.Algorithm == "" {
		return "", fmt.Errorf("%w: missing alg", ErrInvalidHeader)
	}
	if header.Encryption == "" {
		return "", fmt.Errorf("%w: missing enc", ErrInvalidHeader)
	}
	cekLen, err := contentKeyLen(header.Encryption)
	if err != nil {
		return "", err
	}

	var cek []byte
	switch header.Algorithm {
	case AlgDir:
		cek, err = octets(key)
		if err != nil {
			return "", err
		}
		if len(cek) != cekLen {
			return "", fmt.Errorf("%w: dir key length %d want %d", ErrInvalidKey, len(cek), cekLen)
		}
	default:
		cek = make([]byte, cekLen)
		if _, err := io.ReadFull(rand.Reader, cek); err != nil {
			return "", fmt.Errorf("jwe: generate CEK: %w", err)
		}
	}

	encKey, err := wrapKey(header.Algorithm, cek, key)
	if err != nil {
		return "", err
	}

	hb, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("jwe: encode header: %w", err)
	}
	rawHeader := encodeBase64URL(hb)
	// RFC 7516 section 5.1 step 14: AAD is ASCII(BASE64URL(UTF8(JWE Protected Header)))
	// so any tampering with header parameters fails AEAD tag verification.
	aad := []byte(rawHeader)

	iv, ciphertext, tag, err := encryptContent(header.Encryption, cek, aad, plaintext)
	if err != nil {
		return "", err
	}

	return rawHeader + "." +
		encodeBase64URL(encKey) + "." +
		encodeBase64URL(iv) + "." +
		encodeBase64URL(ciphertext) + "." +
		encodeBase64URL(tag), nil
}

// Decrypt parses and decrypts a JWE Compact Serialization token
// (RFC 7516 section 5.2, https://www.rfc-editor.org/rfc/rfc7516#section-5.2).
//
// For [AlgDir], key must be the shared CEK ([]byte). For [AlgRSAOAEP] and
// [AlgRSAOAEP256], key must be an *rsa.PrivateKey. The AEAD authentication tag
// over the protected header (AAD) and ciphertext is verified before returning
// plaintext.
//
// Returns [ErrMalformed], [ErrInvalidHeader], [ErrAlgorithm], [ErrInvalidKey],
// or [ErrDecrypt] on failure. Safe for concurrent use.
func Decrypt(token string, key any) (plaintext []byte, header Header, err error) {
	c, err := ParseCompact(token)
	if err != nil {
		return nil, Header{}, err
	}
	cekLen, err := contentKeyLen(c.Header.Encryption)
	if err != nil {
		return nil, Header{}, err
	}
	cek, err := unwrapKey(c.Header.Algorithm, c.EncryptedKey, key, cekLen)
	if err != nil {
		return nil, Header{}, err
	}
	plain, err := decryptContent(c.Header.Encryption, cek, []byte(c.RawHeader), c.IV, c.Ciphertext, c.Tag)
	if err != nil {
		return nil, Header{}, err
	}
	return plain, c.Header, nil
}
