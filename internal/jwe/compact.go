package jwe

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// Compact is a parsed JWE in Compact Serialization
// (RFC 7516 sections 3.1 and 7.1, https://www.rfc-editor.org/rfc/rfc7516#section-3.1).
//
// Compact Serialization concatenates five base64url-encoded segments separated
// by '.' characters: Protected Header, Encrypted Key, Initialization Vector,
// Ciphertext, and Authentication Tag. Raw* fields preserve the original
// base64url segments so the exact RawHeader bytes can be used as AEAD AAD
// during decryption.
type Compact struct {
	Header       Header
	EncryptedKey []byte
	IV           []byte
	Ciphertext   []byte
	Tag          []byte

	RawHeader       string
	RawEncryptedKey string
	RawIV           string
	RawCiphertext   string
	RawTag          string
}

// LooksLikeCompact reports whether s has five dot-separated segments, the
// structural shape of a JWE Compact Serialization token (RFC 7516 section 9,
// https://www.rfc-editor.org/rfc/rfc7516#section-9).
//
// This is a fast structural check only; it does not validate base64url encoding
// or header JSON.
func LooksLikeCompact(s string) bool {
	if s == "" {
		return false
	}
	return strings.Count(s, ".") == 4
}

// ParseCompact decodes a JWE Compact Serialization token without decrypting
// or authenticating its ciphertext (RFC 7516 section 7.1,
// https://www.rfc-editor.org/rfc/rfc7516#section-7.1).
//
// Callers MUST NOT trust any unverified header parameters or ciphertext until
// [Decrypt] succeeds. Returns [ErrMalformed] if the token does not have five
// valid base64url segments, or [ErrInvalidHeader] if the protected header JSON
// is invalid or missing required "alg"/"enc" fields.
func ParseCompact(token string) (*Compact, error) {
	if token == "" {
		return nil, fmt.Errorf("%w: empty string", ErrMalformed)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 5 {
		return nil, fmt.Errorf("%w: expected 5 segments", ErrMalformed)
	}
	headerJSON, err := decodeBase64URL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	encKey, err := decodeBase64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: encrypted_key: %v", ErrMalformed, err)
	}
	iv, err := decodeBase64URL(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: iv: %v", ErrMalformed, err)
	}
	ct, err := decodeBase64URL(parts[3])
	if err != nil {
		return nil, fmt.Errorf("%w: ciphertext: %v", ErrMalformed, err)
	}
	tag, err := decodeBase64URL(parts[4])
	if err != nil {
		return nil, fmt.Errorf("%w: tag: %v", ErrMalformed, err)
	}
	var header Header
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, err
	}
	return &Compact{
		Header:          header,
		EncryptedKey:    encKey,
		IV:              iv,
		Ciphertext:      ct,
		Tag:             tag,
		RawHeader:       parts[0],
		RawEncryptedKey: parts[1],
		RawIV:           parts[2],
		RawCiphertext:   parts[3],
		RawTag:          parts[4],
	}, nil
}

// String reassembles the five-part JWE Compact Serialization from the Raw*
// fields (RFC 7516 section 7.1, https://www.rfc-editor.org/rfc/rfc7516#section-7.1).
// Returns "" if c is nil.
func (c *Compact) String() string {
	if c == nil {
		return ""
	}
	return c.RawHeader + "." + c.RawEncryptedKey + "." + c.RawIV + "." + c.RawCiphertext + "." + c.RawTag
}

func encodeBase64URL(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeBase64URL(s string) ([]byte, error) {
	if s == "" {
		return []byte{}, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err == nil {
		return b, nil
	}
	b, err2 := base64.URLEncoding.DecodeString(s)
	if err2 != nil {
		return nil, err
	}
	return b, nil
}
