// Package sdjwt implements Selective Disclosure for JSON Web Tokens (SD-JWT)
// as specified in RFC 9901.
//
// An SD-JWT enables an Issuer to sign a JWT whose payload contains cryptographic
// digests of selectively disclosable claims, accompanied by the cleartext
// salted Disclosures. A Holder can then present a subset of those Disclosures
// to a Verifier, optionally binding the presentation with a Key Binding JWT
// (KB-JWT) proving possession of the key referenced in the Issuer-signed JWT's
// "cnf" claim.
//
// Standards implemented:
//   - RFC 9901: Selective Disclosure for JWTs (SD-JWT)
//     (https://www.rfc-editor.org/rfc/rfc9901)
//   - RFC 7515: JSON Web Signature (JWS)
//     (https://www.rfc-editor.org/rfc/rfc7515)
//   - RFC 7800: Proof-of-Possession Key Semantics for JWTs ("cnf")
//     (https://www.rfc-editor.org/rfc/rfc7800)
package sdjwt
