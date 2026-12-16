package sdjwt

import "errors"

var (
	// ErrMalformed indicates that a serialized SD-JWT or disclosure does not
	// conform to the compact format or JSON structure (RFC 9901 sections 4 and 4.2,
	// https://www.rfc-editor.org/rfc/rfc9901#section-4).
	ErrMalformed = errors.New("sdjwt: malformed token")

	// ErrInvalidDisclosure indicates that a disclosure fails decoding, structure,
	// reserved-name, or placement checks (RFC 9901 sections 4.2 and 7.1,
	// https://www.rfc-editor.org/rfc/rfc9901#section-7.1).
	ErrInvalidDisclosure = errors.New("sdjwt: invalid disclosure")

	// ErrDuplicateDigest indicates that two presented disclosures produce the
	// same digest or a digest appears more than once in the payload
	// (RFC 9901 section 7.1, https://www.rfc-editor.org/rfc/rfc9901#section-7.1).
	ErrDuplicateDigest = errors.New("sdjwt: duplicate disclosure digest")

	// ErrUnusedDisclosure indicates that a presented disclosure does not match
	// any digest in the Issuer-signed JWT or a recursively disclosed value
	// (RFC 9901 section 7.1, https://www.rfc-editor.org/rfc/rfc9901#section-7.1).
	ErrUnusedDisclosure = errors.New("sdjwt: unused disclosure")

	// ErrClaimCollision indicates that a disclosed claim name already exists in
	// the target JSON object (RFC 9901 section 7.1,
	// https://www.rfc-editor.org/rfc/rfc9901#section-7.1).
	ErrClaimCollision = errors.New("sdjwt: disclosed claim collides with existing claim")

	// ErrUnsupportedHashAlg indicates that the "_sd_alg" value is not a
	// supported cryptographic hash algorithm (RFC 9901 section 4.1.1,
	// https://www.rfc-editor.org/rfc/rfc9901#section-4.1.1).
	ErrUnsupportedHashAlg = errors.New("sdjwt: unsupported _sd_alg")

	// ErrKeyBindingRequired indicates that the verifier requires a Key Binding
	// JWT (KB-JWT) but none was present in the presentation (RFC 9901 section 7.3,
	// https://www.rfc-editor.org/rfc/rfc9901#section-7.3).
	ErrKeyBindingRequired = errors.New("sdjwt: key binding jwt required")

	// ErrInvalidKeyBinding indicates that the Key Binding JWT failed signature,
	// header, sd_hash, audience, nonce, or freshness verification
	// (RFC 9901 sections 4.3 and 7.3, https://www.rfc-editor.org/rfc/rfc9901#section-7.3).
	ErrInvalidKeyBinding = errors.New("sdjwt: invalid key binding jwt")
)
