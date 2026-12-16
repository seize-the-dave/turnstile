package oauth2

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jwk"
	"go-auth/internal/jws"
	"go-auth/internal/jwt"
)

// DPoP HTTP header names, token type, JWT media type, and error codes
// (RFC 9449, https://www.rfc-editor.org/rfc/rfc9449).
const (
	// HeaderDPoP is the HTTP request header carrying a DPoP proof JWT
	// (RFC 9449 section 4.1, https://www.rfc-editor.org/rfc/rfc9449#section-4.1).
	HeaderDPoP = "DPoP"
	// HeaderDPoPNonce is the HTTP response header carrying a server-provided DPoP
	// nonce (RFC 9449 section 8, https://www.rfc-editor.org/rfc/rfc9449#section-8).
	HeaderDPoPNonce = "DPoP-Nonce"
	// TokenTypeDPoP is the OAuth 2.0 token_type for DPoP-bound access tokens
	// (RFC 9449 section 5, https://www.rfc-editor.org/rfc/rfc9449#section-5).
	TokenTypeDPoP = "DPoP"
	// DPoPProofJWTType is the required JOSE "typ" header value for DPoP proofs
	// (RFC 9449 section 4.2, https://www.rfc-editor.org/rfc/rfc9449#section-4.2).
	DPoPProofJWTType = "dpop+jwt"
	// ErrInvalidDPoPProof is returned when a DPoP proof is missing, malformed,
	// fails signature or claim verification, or is replayed
	// (RFC 9449 section 5, https://www.rfc-editor.org/rfc/rfc9449#section-5).
	ErrInvalidDPoPProof ErrorCode = "invalid_dpop_proof"
	// ErrUseDPoPNonce is returned when the server requires a fresh server-issued
	// nonce in the DPoP proof (RFC 9449 section 8, https://www.rfc-editor.org/rfc/rfc9449#section-8).
	ErrUseDPoPNonce ErrorCode = "use_dpop_nonce"
)

// DPoPProofClaims holds the JWT claims set of a DPoP proof
// (RFC 9449 section 4.2, https://www.rfc-editor.org/rfc/rfc9449#section-4.2).
type DPoPProofClaims struct {
	// JTI is a unique identifier for the DPoP proof JWT used to detect replay.
	JTI string `json:"jti"`
	// HTM is the HTTP method of the request to which the proof is attached.
	HTM string `json:"htm"`
	// HTU is the HTTP URI of the request without query and fragment parts.
	HTU string `json:"htu"`
	// IAT is the creation timestamp of the DPoP proof JWT.
	IAT *jwt.NumericDate `json:"iat"`
	// ATH is the base64url-encoded SHA-256 hash of the presented access token
	// (required when presenting a DPoP-bound access token to a resource server).
	ATH string `json:"ath,omitempty"`
	// Nonce is the optional server-provided nonce value (RFC 9449 section 8).
	Nonce string `json:"nonce,omitempty"`
}

// DPoPProof represents a cryptographically verified DPoP proof JWT together
// with the client's embedded public JWK and its SHA-256 thumbprint
// (RFC 9449 section 4.3 and section 6.1, https://www.rfc-editor.org/rfc/rfc9449#section-4.3).
type DPoPProof struct {
	// Header is the verified JWS protected header (typ="dpop+jwt", asymmetric alg, jwk).
	Header jws.Header
	// Claims are the verified DPoP proof claims.
	Claims DPoPProofClaims
	// JWK is the client's public key extracted from the JOSE "jwk" header.
	JWK jwk.Key
	// Thumbprint is the RFC 7638 base64url SHA-256 JWK thumbprint ("jkt") used
	// to bind issued tokens via cnf.jkt (RFC 9449 section 6.1).
	Thumbprint string
}

// DPoPValidateOptions configures DPoP proof verification under RFC 9449 section 4.3
// (https://www.rfc-editor.org/rfc/rfc9449#section-4.3).
type DPoPValidateOptions struct {
	// Method is the HTTP request method matched case-insensitively against "htm".
	Method string
	// HTU is the expected HTTP URI without query or fragment matched against "htu".
	HTU string
	// AccessToken, when non-empty, requires a matching "ath" claim (protected
	// resource access per RFC 9449 section 7.1).
	AccessToken string
	// ExpectedNonce, when non-empty, requires the "nonce" claim to equal it.
	ExpectedNonce string
	// RequireNonce rejects proofs without a "nonce" claim with ErrUseDPoPNonce.
	RequireNonce bool
	// Now overrides the current time for iat checks; defaults to time.Now.
	Now time.Time
	// MaxAge is the maximum permitted age of the "iat" claim (default 5m).
	MaxAge time.Duration
	// ClockSkew allows "iat" slightly in the future (default 30s).
	ClockSkew time.Duration
	// ReplayStore, when non-nil, rejects reused "jti" values (RFC 9449 section 11.1).
	ReplayStore DPoPReplayStore
	// Algorithms is the allowed asymmetric JWS registry; defaults to jwa.AsymmetricRegistry().
	Algorithms jws.Registry
}

// DPoPReplayStore tracks seen DPoP proof "jti" values within their validity
// window to prevent proof replay attacks
// (RFC 9449 section 11.1, https://www.rfc-editor.org/rfc/rfc9449#section-11.1).
// Implementations must be safe for concurrent use by multiple goroutines.
type DPoPReplayStore interface {
	// Seen records jti until expiresAt and returns true if jti was already seen.
	Seen(jti string, expiresAt time.Time) (alreadySeen bool)
}

// MemoryDPoPReplayStore is an in-memory DPoPReplayStore guarded by a mutex.
// It is safe for concurrent use by multiple goroutines.
type MemoryDPoPReplayStore struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// NewMemoryDPoPReplayStore constructs an empty MemoryDPoPReplayStore.
func NewMemoryDPoPReplayStore() *MemoryDPoPReplayStore {
	return &MemoryDPoPReplayStore{seen: make(map[string]time.Time)}
}

// Seen records jti until expiresAt (evicting expired entries) and returns true
// if jti was already observed (RFC 9449 section 11.1).
func (s *MemoryDPoPReplayStore) Seen(jti string, expiresAt time.Time) bool {
	if s == nil || jti == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, exp := range s.seen {
		if now.After(exp) {
			delete(s.seen, k)
		}
	}
	if _, ok := s.seen[jti]; ok {
		return true
	}
	s.seen[jti] = expiresAt
	return false
}

// ValidateDPoPProof parses and verifies a compact DPoP proof JWT against all
// RFC 9449 section 4.3 checks (https://www.rfc-editor.org/rfc/rfc9449#section-4.3).
//
// RFC 9449 section 4.2 (https://www.rfc-editor.org/rfc/rfc9449#section-4.2):
//
//	"alg: An identifier for a JWS asymmetric digital signature algorithm from
//	[IANA.JOSE.ALGS]. It MUST NOT be none or an identifier for a symmetric
//	algorithm (Message Authentication Code (MAC))."
//
// Returns ErrInvalidDPoPProof on signature, header, claim, or replay failures,
// and ErrUseDPoPNonce when a required nonce is absent.
func ValidateDPoPProof(proofJWT string, opts DPoPValidateOptions) (*DPoPProof, error) {
	if proofJWT == "" {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP proof is required")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	maxAge := opts.MaxAge
	if maxAge == 0 {
		maxAge = 5 * time.Minute
	}
	skew := opts.ClockSkew
	if skew == 0 {
		skew = 30 * time.Second
	}
	algs := opts.Algorithms
	if algs == nil {
		algs = jwa.AsymmetricRegistry()
	}

	// RFC 9449 section 4.3 checks 5-7 (https://www.rfc-editor.org/rfc/rfc9449#section-4.3):
	//
	//	"5. The alg JOSE Header Parameter indicates a registered asymmetric
	//	digital signature algorithm [IANA.JOSE.ALGS], is not none, is supported
	//	by the application, and is acceptable per local policy."
	//	"6. The JWT signature verifies with the public key contained in the jwk
	//	JOSE Header Parameter."
	//	"7. The jwk JOSE Header Parameter does not contain a private key."
	c, err := jws.Verify(proofJWT, jws.VerifyOptions{
		Algorithms: algs,
		Allowed:    asymmetricAlgNames(algs),
		KeyFunc: func(h jws.Header) (any, error) {
			key, err := jwkFromHeader(h)
			if err != nil {
				return nil, err
			}
			return key.PublicKey()
		},
	})
	if err != nil {
		return nil, NewError(ErrInvalidDPoPProof, "invalid DPoP proof signature")
	}
	// RFC 9449 section 4.3 check 4:
	//
	//	"4. The typ JOSE Header Parameter has the value dpop+jwt."
	if c.Header.Type != DPoPProofJWTType {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP proof typ must be dpop+jwt")
	}
	pubJWK, err := jwkFromHeader(c.Header)
	if err != nil {
		return nil, NewError(ErrInvalidDPoPProof, err.Error())
	}
	jkt, err := pubJWK.ThumbprintSHA256()
	if err != nil {
		return nil, NewError(ErrInvalidDPoPProof, "invalid DPoP jwk")
	}

	var claims DPoPProofClaims
	if err := json.Unmarshal(c.Payload, &claims); err != nil {
		return nil, NewError(ErrInvalidDPoPProof, "invalid DPoP proof claims")
	}
	if claims.JTI == "" || claims.HTM == "" || claims.HTU == "" || claims.IAT == nil {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP proof missing required claims")
	}
	// RFC 9449 section 4.3 checks 8-9:
	//
	//	"8. The htm claim matches the HTTP method of the current request."
	//	"9. The htu claim matches the HTTP URI value for the HTTP request in
	//	which the JWT was received, ignoring any query and fragment parts."
	if !strings.EqualFold(claims.HTM, opts.Method) {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP htm mismatch")
	}
	if normalizeHTU(claims.HTU) != normalizeHTU(opts.HTU) {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP htu mismatch")
	}
	iat := claims.IAT.Time
	if iat.After(now.Add(skew)) {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP iat in the future")
	}
	if now.Sub(iat) > maxAge {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP proof expired")
	}
	// RFC 9449 section 4.3 check 10:
	//
	//	"10. If the server provided a nonce value to the client, the nonce
	//	claim matches the server-provided nonce value."
	if opts.RequireNonce || opts.ExpectedNonce != "" {
		if claims.Nonce == "" {
			return nil, NewError(ErrUseDPoPNonce, "DPoP nonce required")
		}
		if opts.ExpectedNonce != "" && claims.Nonce != opts.ExpectedNonce {
			return nil, NewError(ErrInvalidDPoPProof, "DPoP nonce mismatch")
		}
	}
	if opts.AccessToken != "" {
		want := AccessTokenHash(opts.AccessToken)
		if claims.ATH != want {
			return nil, NewError(ErrInvalidDPoPProof, "DPoP ath mismatch")
		}
	}
	if opts.ReplayStore != nil && opts.ReplayStore.Seen(claims.JTI, iat.Add(maxAge)) {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP proof replayed")
	}

	return &DPoPProof{
		Header:     c.Header,
		Claims:     claims,
		JWK:        pubJWK,
		Thumbprint: jkt,
	}, nil
}

// AccessTokenHash computes the unpadded base64url-encoded SHA-256 hash of
// accessToken for the DPoP "ath" claim
// (RFC 9449 section 4.2, https://www.rfc-editor.org/rfc/rfc9449#section-4.2).
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// HTUFromRequest builds the canonical DPoP "htu" HTTP URI from scheme, host,
// and path, omitting query and fragment components
// (RFC 9449 section 4.2, https://www.rfc-editor.org/rfc/rfc9449#section-4.2).
func HTUFromRequest(scheme, host, path string) string {
	if scheme == "" {
		scheme = "https"
	}
	if path == "" {
		path = "/"
	}
	return strings.TrimRight(scheme, ":") + "://" + host + path
}

func normalizeHTU(u string) string {
	return strings.TrimRight(u, "/")
}

func jwkFromHeader(h jws.Header) (jwk.Key, error) {
	if h.Extra == nil {
		return jwk.Key{}, fmt.Errorf("missing jwk")
	}
	raw, ok := h.Extra["jwk"]
	if !ok {
		return jwk.Key{}, fmt.Errorf("missing jwk")
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return jwk.Key{}, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return jwk.Key{}, err
	}
	for _, priv := range []string{"d", "p", "q", "dp", "dq", "qi", "oth"} {
		if _, ok := m[priv]; ok {
			return jwk.Key{}, fmt.Errorf("DPoP jwk must not contain private parameters")
		}
	}
	var key jwk.Key
	if err := json.Unmarshal(b, &key); err != nil {
		return jwk.Key{}, err
	}
	if key.KeyType == "" {
		return jwk.Key{}, fmt.Errorf("jwk missing kty")
	}
	return key, nil
}

func asymmetricAlgNames(reg jws.Registry) []string {
	out := make([]string, 0, len(reg))
	for name := range reg {
		out = append(out, name)
	}
	return out
}
