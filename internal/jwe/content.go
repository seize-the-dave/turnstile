package jwe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
)

// AES-GCM content encryption algorithm identifiers ("enc" header parameter,
// RFC 7518 section 5.3, https://www.rfc-editor.org/rfc/rfc7518#section-5.3).
//
// RFC 7518 section 5.3:
//
//	"Use of an IV of size 96 bits is REQUIRED with this algorithm."
//	"The requested size of the Authentication Tag output MUST be 128 bits,
//	regardless of the key size."
const (
	// EncA128GCM identifies AES-128 in Galois/Counter Mode (16-octet CEK,
	// RFC 7518 section 5.3).
	EncA128GCM = "A128GCM"

	// EncA192GCM identifies AES-192 in Galois/Counter Mode (24-octet CEK,
	// RFC 7518 section 5.3).
	EncA192GCM = "A192GCM"

	// EncA256GCM identifies AES-256 in Galois/Counter Mode (32-octet CEK,
	// RFC 7518 section 5.3).
	EncA256GCM = "A256GCM"
)

type contentEnc struct {
	name   string
	keyLen int
}

var contentAlgs = map[string]contentEnc{
	EncA128GCM: {name: EncA128GCM, keyLen: 16},
	EncA192GCM: {name: EncA192GCM, keyLen: 24},
	EncA256GCM: {name: EncA256GCM, keyLen: 32},
}

func contentKeyLen(enc string) (int, error) {
	c, ok := contentAlgs[enc]
	if !ok {
		return 0, fmt.Errorf("%w: enc %q", ErrAlgorithm, enc)
	}
	return c.keyLen, nil
}

func encryptContent(enc string, cek, aad, plaintext []byte) (iv, ciphertext, tag []byte, err error) {
	if _, err := contentKeyLen(enc); err != nil {
		return nil, nil, nil, err
	}
	if len(cek) != contentAlgs[enc].keyLen {
		return nil, nil, nil, fmt.Errorf("%w: CEK length %d for %s", ErrInvalidKey, len(cek), enc)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("jwe: aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("jwe: gcm: %w", err)
	}
	iv = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, nil, nil, fmt.Errorf("jwe: iv: %w", err)
	}
	sealed := gcm.Seal(nil, iv, plaintext, aad)
	tagSize := gcm.Overhead()
	if len(sealed) < tagSize {
		return nil, nil, nil, fmt.Errorf("%w: sealed too short", ErrDecrypt)
	}
	ciphertext = sealed[:len(sealed)-tagSize]
	tag = sealed[len(sealed)-tagSize:]
	return iv, ciphertext, tag, nil
}

func decryptContent(enc string, cek, aad, iv, ciphertext, tag []byte) ([]byte, error) {
	if _, err := contentKeyLen(enc); err != nil {
		return nil, err
	}
	if len(cek) != contentAlgs[enc].keyLen {
		return nil, fmt.Errorf("%w: CEK length %d for %s", ErrInvalidKey, len(cek), enc)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, fmt.Errorf("jwe: aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("jwe: gcm: %w", err)
	}
	// RFC 7518 section 5.3: AES-GCM requires a 96-bit (12-byte) IV.
	if len(iv) != gcm.NonceSize() {
		return nil, fmt.Errorf("%w: iv length %d", ErrDecrypt, len(iv))
	}
	sealed := append(append([]byte{}, ciphertext...), tag...)
	plain, err := gcm.Open(nil, iv, sealed, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}
