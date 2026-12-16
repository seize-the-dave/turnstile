package sdjwt

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// Disclosure represents a single selectively disclosable claim (object property
// or array element) in an SD-JWT (RFC 9901 section 4.2,
// https://www.rfc-editor.org/rfc/rfc9901#section-4.2).
//
// For an object property, IsArrayElement is false and the JSON array is
// [salt, claim_name, claim_value]. For an array element, IsArrayElement is true
// and the JSON array is [salt, value].
type Disclosure struct {
	// Salt is the random salt string for this disclosure (RFC 9901 section 4.2.1).
	Salt string
	// ClaimName is the claim name for object property disclosures; empty for
	// array element disclosures.
	ClaimName string
	// Value is the disclosed claim value.
	Value any
	// IsArrayElement is true for 2-element array disclosures ([salt, value])
	// and false for 3-element object property disclosures ([salt, name, value]).
	IsArrayElement bool
	// Encoded is the unpadded base64url-encoded UTF-8 JSON array.
	Encoded string
	// Digest is the base64url-encoded hash of Encoded under the SD-JWT's _sd_alg.
	Digest string
}

// NewDisclosure creates a salted object-property [Disclosure] and computes its
// digest using hashAlg (defaulting to "sha-256" when empty) per RFC 9901
// section 4.2.1 (https://www.rfc-editor.org/rfc/rfc9901#section-4.2.1).
//
// Claim names "_sd" and "..." are reserved and rejected with
// [ErrInvalidDisclosure] (RFC 9901 section 4.2.1). Safe for concurrent use.
func NewDisclosure(hashAlg, claimName string, value any) (Disclosure, error) {
	if claimName == "" || claimName == ClaimSD || claimName == ClaimArrayDigest {
		return Disclosure{}, fmt.Errorf("%w: forbidden claim name %q", ErrInvalidDisclosure, claimName)
	}
	salt, err := generateSalt()
	if err != nil {
		return Disclosure{}, err
	}
	return newObjectDisclosureWithSalt(hashAlg, salt, claimName, value)
}

func newObjectDisclosureWithSalt(hashAlg, salt, claimName string, value any) (Disclosure, error) {
	raw, err := json.Marshal([]any{salt, claimName, value})
	if err != nil {
		return Disclosure{}, fmt.Errorf("sdjwt: encode disclosure: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	digest, err := ComputeDigest(hashAlg, encoded)
	if err != nil {
		return Disclosure{}, err
	}
	return Disclosure{
		Salt:           salt,
		ClaimName:      claimName,
		Value:          value,
		IsArrayElement: false,
		Encoded:        encoded,
		Digest:         digest,
	}, nil
}

// NewArrayDisclosure creates a salted array-element [Disclosure] and computes
// its digest using hashAlg (defaulting to "sha-256" when empty) per RFC 9901
// section 4.2.2 (https://www.rfc-editor.org/rfc/rfc9901#section-4.2.2).
// Safe for concurrent use.
func NewArrayDisclosure(hashAlg string, value any) (Disclosure, error) {
	salt, err := generateSalt()
	if err != nil {
		return Disclosure{}, err
	}
	raw, err := json.Marshal([]any{salt, value})
	if err != nil {
		return Disclosure{}, fmt.Errorf("sdjwt: encode array disclosure: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	digest, err := ComputeDigest(hashAlg, encoded)
	if err != nil {
		return Disclosure{}, err
	}
	return Disclosure{
		Salt:           salt,
		Value:          value,
		IsArrayElement: true,
		Encoded:        encoded,
		Digest:         digest,
	}, nil
}

// ParseDisclosure decodes a base64url-encoded disclosure string and computes
// its digest under hashAlg (RFC 9901 sections 4.2 and 7.1,
// https://www.rfc-editor.org/rfc/rfc9901#section-4.2).
//
// Returns [ErrInvalidDisclosure] if encoded is not valid unpadded base64url,
// not a 2- or 3-element JSON array, has a non-string salt or claim name, or
// uses a reserved claim name ("_sd" or "..."). Safe for concurrent use.
func ParseDisclosure(encoded, hashAlg string) (Disclosure, error) {
	if encoded == "" {
		return Disclosure{}, fmt.Errorf("%w: empty disclosure", ErrInvalidDisclosure)
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return Disclosure{}, fmt.Errorf("%w: base64url decode: %v", ErrInvalidDisclosure, err)
	}
	var arr []any
	if err := json.Unmarshal(raw, &arr); err != nil {
		return Disclosure{}, fmt.Errorf("%w: json decode: %v", ErrInvalidDisclosure, err)
	}
	if len(arr) != 2 && len(arr) != 3 {
		return Disclosure{}, fmt.Errorf("%w: expected 2 or 3 elements, got %d", ErrInvalidDisclosure, len(arr))
	}
	salt, ok := arr[0].(string)
	if !ok || salt == "" {
		return Disclosure{}, fmt.Errorf("%w: salt must be a non-empty string", ErrInvalidDisclosure)
	}
	digest, err := ComputeDigest(hashAlg, encoded)
	if err != nil {
		return Disclosure{}, err
	}
	if len(arr) == 2 {
		return Disclosure{
			Salt:           salt,
			Value:          arr[1],
			IsArrayElement: true,
			Encoded:        encoded,
			Digest:         digest,
		}, nil
	}
	claimName, ok := arr[1].(string)
	if !ok || claimName == "" {
		return Disclosure{}, fmt.Errorf("%w: claim name must be a non-empty string", ErrInvalidDisclosure)
	}
	// RFC 9901 section 7.1: "_sd" and "..." are reserved and MUST NOT appear as
	// selectively disclosable claim names.
	if claimName == ClaimSD || claimName == ClaimArrayDigest {
		return Disclosure{}, fmt.Errorf("%w: forbidden claim name %q", ErrInvalidDisclosure, claimName)
	}
	return Disclosure{
		Salt:           salt,
		ClaimName:      claimName,
		Value:          arr[2],
		IsArrayElement: false,
		Encoded:        encoded,
		Digest:         digest,
	}, nil
}
