package sdjwt

import (
	"encoding/json"
	"fmt"
	"sort"

	"go-auth/internal/jwk"
	"go-auth/internal/jws"
)

// SDObject marks a nested JSON object whose Disclosable properties should be
// encoded as salted disclosures referenced from the object's "_sd" array
// (RFC 9901 section 4.2.4, https://www.rfc-editor.org/rfc/rfc9901#section-4.2.4).
type SDObject struct {
	// Plain holds always-disclosed properties of the nested object.
	Plain map[string]any
	// Disclosable holds selectively disclosable properties of the nested object.
	Disclosable map[string]any
	// DecoyCount is the number of random decoy digests to add to this object's
	// "_sd" array (RFC 9901 section 4.2.5).
	DecoyCount int
}

// SDArrayElement wraps a single slice element so that [Issue] encodes it as a
// 2-element array disclosure and places {"...": "<digest>"} in the containing
// JSON array (RFC 9901 section 4.2.2,
// https://www.rfc-editor.org/rfc/rfc9901#section-4.2.2).
type SDArrayElement struct {
	// Value is the selectively disclosable element value.
	Value any
}

// IssueOptions configures SD-JWT issuance (RFC 9901 section 4,
// https://www.rfc-editor.org/rfc/rfc9901#section-4).
type IssueOptions struct {
	// Header is the JWS protected header for the Issuer-signed JWT.
	// Header.Algorithm is populated from Algorithm.Name() if empty.
	Header jws.Header
	// Algorithm is the JWS signing algorithm (required).
	Algorithm jws.Algorithm
	// SigningKey is the Issuer's signing key passed to Algorithm.Sign (required).
	SigningKey any
	// HashAlg is the "_sd_alg" hash algorithm; defaults to "sha-256" when empty
	// (RFC 9901 section 4.1.1).
	HashAlg string
	// OmitSDAlg omits the "_sd_alg" claim from the payload when HashAlg is
	// "sha-256" (RFC 9901 section 4.1.1 defaults omitted "_sd_alg" to "sha-256").
	OmitSDAlg bool
	// PlainClaims are top-level claims always visible in the Issuer-signed JWT.
	PlainClaims map[string]any
	// DisclosableClaims are top-level claims encoded as salted disclosures whose
	// digests are placed in the top-level "_sd" array.
	DisclosableClaims map[string]any
	// DecoyCount is the number of random decoy digests to add to the top-level
	// "_sd" array (RFC 9901 section 4.2.5).
	DecoyCount int
	// HolderKey optionally binds the SD-JWT to a Holder's public key by setting
	// the "cnf": {"jwk": ...} claim in the Issuer-signed JWT (RFC 9901 section 4.1.2;
	// RFC 7800 section 3.2).
	HolderKey *jwk.Key
}

// Issued holds the result of [Issue]: the serialized-ready [SDJWT] together
// with the decoded [Disclosure] metadata for convenient selection by a Holder.
type Issued struct {
	// Token is the issued SD-JWT (without a Key Binding JWT).
	Token *SDJWT
	// Disclosures contains the structured disclosure records in the same order
	// as Token.Disclosures.
	Disclosures []Disclosure
}

// Issue constructs and signs an SD-JWT with salted disclosures according to
// RFC 9901 section 4 (https://www.rfc-editor.org/rfc/rfc9901#section-4).
//
// PlainClaims and DisclosableClaims may contain nested [SDObject] values and
// slices containing [SDArrayElement] items for recursive and array-element
// selective disclosure. Safe for concurrent use when opts.Algorithm is safe for
// concurrent use.
func Issue(opts IssueOptions) (*Issued, error) {
	if opts.Algorithm == nil {
		return nil, fmt.Errorf("sdjwt: signing algorithm is required")
	}
	_, hashAlg, err := newHash(opts.HashAlg)
	if err != nil {
		return nil, err
	}

	var disclosures []Disclosure
	payload, err := buildObject(hashAlg, opts.PlainClaims, opts.DisclosableClaims, opts.DecoyCount, &disclosures)
	if err != nil {
		return nil, err
	}

	if !opts.OmitSDAlg || hashAlg != HashAlgSHA256 {
		payload[ClaimSDAlg] = hashAlg
	}

	if opts.HolderKey != nil {
		if _, exists := payload["cnf"]; exists {
			return nil, fmt.Errorf("%w: cnf already present in plain claims", ErrClaimCollision)
		}
		payload["cnf"] = map[string]any{"jwk": opts.HolderKey}
	}

	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("sdjwt: marshal payload: %w", err)
	}

	issuerJWT, err := jws.Sign(opts.Header, rawPayload, opts.Algorithm, opts.SigningKey)
	if err != nil {
		return nil, fmt.Errorf("sdjwt: sign issuer jwt: %w", err)
	}

	encodedDisclosures := make([]string, len(disclosures))
	for i, d := range disclosures {
		encodedDisclosures[i] = d.Encoded
	}

	return &Issued{
		Token: &SDJWT{
			IssuerJWT:   issuerJWT,
			Disclosures: encodedDisclosures,
		},
		Disclosures: disclosures,
	}, nil
}

func buildObject(hashAlg string, plain, disclosable map[string]any, decoyCount int, out *[]Disclosure) (map[string]any, error) {
	obj := make(map[string]any, len(plain)+1)
	for k, v := range plain {
		if k == ClaimSD || k == ClaimArrayDigest {
			return nil, fmt.Errorf("%w: forbidden claim name %q", ErrInvalidDisclosure, k)
		}
		processed, err := processValue(hashAlg, v, out)
		if err != nil {
			return nil, err
		}
		obj[k] = processed
	}

	var digests []string
	// Sort disclosable keys for deterministic processing; digests themselves are
	// sorted below so key order is not leaked in "_sd" (RFC 9901 section 4.2.4).
	keys := make([]string, 0, len(disclosable))
	for k := range disclosable {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		if _, exists := obj[k]; exists {
			return nil, fmt.Errorf("%w: %q", ErrClaimCollision, k)
		}
		processed, err := processValue(hashAlg, disclosable[k], out)
		if err != nil {
			return nil, err
		}
		d, err := NewDisclosure(hashAlg, k, processed)
		if err != nil {
			return nil, err
		}
		*out = append(*out, d)
		digests = append(digests, d.Digest)
	}

	for i := 0; i < decoyCount; i++ {
		decoy, err := generateDecoyDigest(hashAlg)
		if err != nil {
			return nil, err
		}
		digests = append(digests, decoy)
	}

	if len(digests) > 0 {
		sort.Strings(digests)
		obj[ClaimSD] = digests
	}
	return obj, nil
}

func processValue(hashAlg string, v any, out *[]Disclosure) (any, error) {
	switch val := v.(type) {
	case SDObject:
		return buildObject(hashAlg, val.Plain, val.Disclosable, val.DecoyCount, out)
	case *SDObject:
		if val == nil {
			return nil, nil
		}
		return buildObject(hashAlg, val.Plain, val.Disclosable, val.DecoyCount, out)
	case []any:
		arr := make([]any, len(val))
		for i, elem := range val {
			if sdElem, ok := elem.(SDArrayElement); ok {
				inner, err := processValue(hashAlg, sdElem.Value, out)
				if err != nil {
					return nil, err
				}
				d, err := NewArrayDisclosure(hashAlg, inner)
				if err != nil {
					return nil, err
				}
				*out = append(*out, d)
				arr[i] = map[string]any{ClaimArrayDigest: d.Digest}
				continue
			}
			processed, err := processValue(hashAlg, elem, out)
			if err != nil {
				return nil, err
			}
			arr[i] = processed
		}
		return arr, nil
	default:
		return v, nil
	}
}
