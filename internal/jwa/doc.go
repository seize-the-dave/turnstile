// Package jwa implements JSON Web Algorithms (RFC 7518), asymmetric signing
// key-set management with JWK Set publication (RFC 7517), and algorithm
// selection best practices (RFC 8725) for JWS and JWT operations.
//
// Standards implemented:
//   - RFC 7518: JSON Web Algorithms (JWA) (https://www.rfc-editor.org/rfc/rfc7518)
//   - RFC 7517: JSON Web Key (JWK) (https://www.rfc-editor.org/rfc/rfc7517)
//   - RFC 8725: JSON Web Token Best Current Practices (https://www.rfc-editor.org/rfc/rfc8725)
//
// # Recommended algorithms
//
// Prefer asymmetric algorithms for access and ID tokens so resource servers can
// verify signatures with public keys published via JWKS without sharing the
// authorization server secret (RFC 8725 section 3.2):
//
//   - RS256 / RS384 / RS512 (RSASSA-PKCS1-v1_5, RFC 7518 section 3.3)
//   - ES256 / ES384 / ES512 (ECDSA P-256 / P-384 / P-521, RFC 7518 section 3.4)
//
// # Discouraged / restricted algorithms
//
//   - "none" is rejected by default in package jws (unsecured JWS).
//   - HS256 / HS384 / HS512 require a shared secret. Use them only when
//     explicitly configured for tightly controlled, confidential deployments.
//     Do not use HMAC when untrusted parties must validate tokens.
//
// Key generation helpers and [KeySet] support signing-key rotation hooks that
// pair with RFC 7517 JWKS publication.
package jwa
