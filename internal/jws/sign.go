package jws

import (
	"encoding/json"
	"fmt"
)

// Sign builds a JWS Compact Serialization token over payload using alg and key
// (RFC 7515 sections 3.1 and 5.1, https://www.rfc-editor.org/rfc/rfc7515#section-5.1).
//
// If header.Algorithm is non-empty it must match alg.Name() so the protected
// header cannot disagree with the signing algorithm (RFC 8725 section 3.1).
// Passing an algorithm named "none" returns [ErrUnsecured]; use [SignUnsecured]
// when an unsecured JWS is explicitly intended. Safe for concurrent use.
func Sign(header Header, payload []byte, alg Algorithm, key any) (string, error) {
	if alg == nil {
		return "", fmt.Errorf("%w: nil algorithm", ErrAlgorithm)
	}
	// RFC 8725 section 3.1: ensure the header "alg" matches the signing operation.
	if header.Algorithm != "" && header.Algorithm != alg.Name() {
		return "", fmt.Errorf("%w: header alg %q != %q", ErrAlgorithm, header.Algorithm, alg.Name())
	}
	// RFC 7518 section 3.6: disallow accidentally producing an unsecured JWS via Sign.
	if alg.Name() == AlgorithmNone {
		return "", fmt.Errorf("%w: use SignUnsecured for alg none", ErrUnsecured)
	}
	header.Algorithm = alg.Name()
	hb, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("jws: encode header: %w", err)
	}
	rawHeader := encodeBase64URL(hb)
	rawPayload := encodeBase64URL(payload)
	signingInput := []byte(rawHeader + "." + rawPayload)
	sig, err := alg.Sign(key, signingInput)
	if err != nil {
		return "", err
	}
	return rawHeader + "." + rawPayload + "." + encodeBase64URL(sig), nil
}

// SignUnsecured builds an Unsecured JWS Compact Serialization token with
// "alg":"none" and an empty signature segment (RFC 7515 section 3.6;
// RFC 7518 section 3.6, https://www.rfc-editor.org/rfc/rfc7518#section-3.6).
//
// Unsecured JWSs provide no integrity protection and MUST NOT be accepted
// unless integrity is guaranteed by another layer such as end-to-end TLS
// (RFC 8725 section 3.2). Safe for concurrent use.
func SignUnsecured(header Header, payload []byte) (string, error) {
	header.Algorithm = AlgorithmNone
	hb, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("jws: encode header: %w", err)
	}
	return encodeBase64URL(hb) + "." + encodeBase64URL(payload) + ".", nil
}
