package jwt

import (
	"encoding/base64"
	"fmt"
)

// EncodeBase64URL encodes data using base64url without trailing '=' padding
// (RFC 7515 Appendix C, https://www.rfc-editor.org/rfc/rfc7515#appendix-C;
// RFC 7519 section 2, https://www.rfc-editor.org/rfc/rfc7519#section-2).
// Safe for concurrent use.
func EncodeBase64URL(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// DecodeBase64URL decodes a base64url string (RFC 7515 Appendix C / RFC 7519
// section 2), accepting unpadded input first and falling back to padded
// base64url for interoperability with legacy producers. Safe for concurrent use.
func DecodeBase64URL(s string) ([]byte, error) {
	if s == "" {
		return []byte{}, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err == nil {
		return b, nil
	}
	// Some producers emit standard base64url with padding.
	b, err2 := base64.URLEncoding.DecodeString(s)
	if err2 != nil {
		return nil, fmt.Errorf("jwt: base64url decode: %w", err)
	}
	return b, nil
}
