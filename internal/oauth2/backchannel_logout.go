package oauth2

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jws"
	"go-auth/internal/jwt"
)

const (
	// BackChannelLogoutEvent is the required "events" claim member name for
	// OpenID Connect Back-Channel Logout 1.0 Logout Tokens (section 2.4,
	// https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken).
	BackChannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

	// HeaderTypeLogoutJWT is the explicit JWS "typ" header value for Logout
	// Tokens (OpenID Connect Back-Channel Logout 1.0 section 2.4,
	// https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken;
	// RFC 8725 section 3.11).
	HeaderTypeLogoutJWT = "logout+jwt"

	// DefaultLogoutTokenTTL is the default lifetime of a Logout Token.
	// Logout Tokens are short-lived single-use notifications.
	DefaultLogoutTokenTTL = 2 * time.Minute

	// DefaultBackChannelLogoutTimeout is the per-attempt HTTP timeout used by
	// HTTPBackChannelLogoutSender when no custom http.Client is configured.
	DefaultBackChannelLogoutTimeout = 5 * time.Second

	// DefaultBackChannelLogoutMaxAttempts is the default maximum number of
	// delivery attempts for a back-channel logout notification.
	DefaultBackChannelLogoutMaxAttempts = 3

	// DefaultBackChannelLogoutInitialBackoff is the initial exponential backoff
	// delay between retryable back-channel logout delivery attempts.
	DefaultBackChannelLogoutInitialBackoff = 100 * time.Millisecond
)

// BackChannelLogoutDelivery records the outcome of sending a Back-Channel
// Logout 1.0 notification to a single Relying Party.
type BackChannelLogoutDelivery struct {
	// ClientID is the target Relying Party client identifier.
	ClientID string
	// URI is the Relying Party's registered backchannel_logout_uri.
	URI string
	// Delivered reports whether the RP acknowledged the Logout Token with a 2xx response.
	Delivered bool
	// Error describes the delivery failure when Delivered is false.
	Error string
}

// BackChannelLogoutSender delivers signed Logout Tokens to Relying Party
// backchannel_logout_uri endpoints (OpenID Connect Back-Channel Logout 1.0
// section 2.5, https://openid.net/specs/openid-connect-backchannel-1_0.html#bcl_request).
// Implementations must be safe for concurrent use.
type BackChannelLogoutSender interface {
	// SendLogoutToken POSTs logoutToken as application/x-www-form-urlencoded
	// ("logout_token=<jwt>") to uri.
	SendLogoutToken(ctx context.Context, uri, logoutToken string) error
}

// HTTPBackChannelLogoutSender implements BackChannelLogoutSender over HTTP
// with configurable retry and exponential backoff for transient failures
// (network errors, HTTP 429, and HTTP 5xx). Client errors (other 4xx, such as
// 400 Bad Request per section 2.8) are not retried.
//
// Concurrency: HTTPBackChannelLogoutSender is safe for concurrent use once
// initialized.
type HTTPBackChannelLogoutSender struct {
	// Client is the HTTP client used for requests. When nil, a default client
	// with DefaultBackChannelLogoutTimeout is used.
	Client *http.Client
	// MaxAttempts is the total number of attempts (1 disables retries).
	// Defaults to DefaultBackChannelLogoutMaxAttempts when <= 0.
	MaxAttempts int
	// InitialBackoff is the delay before the second attempt; subsequent delays
	// double each attempt. Defaults to DefaultBackChannelLogoutInitialBackoff when <= 0.
	InitialBackoff time.Duration
}

// SendLogoutToken sends an HTTP POST with Content-Type
// application/x-www-form-urlencoded containing logout_token=<jwt> to uri
// (OpenID Connect Back-Channel Logout 1.0 section 2.5,
// https://openid.net/specs/openid-connect-backchannel-1_0.html#bcl_request).
func (s *HTTPBackChannelLogoutSender) SendLogoutToken(ctx context.Context, uri, logoutToken string) error {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return fmt.Errorf("oauth2: backchannel_logout_uri is empty")
	}
	if strings.TrimSpace(logoutToken) == "" {
		return fmt.Errorf("oauth2: logout_token is empty")
	}

	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: DefaultBackChannelLogoutTimeout}
	}
	maxAttempts := s.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = DefaultBackChannelLogoutMaxAttempts
	}
	backoff := s.InitialBackoff
	if backoff <= 0 {
		backoff = DefaultBackChannelLogoutInitialBackoff
	}

	form := url.Values{}
	form.Set("logout_token", logoutToken)
	encoded := form.Encode()

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("oauth2: backchannel logout canceled: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, strings.NewReader(encoded))
		if err != nil {
			return fmt.Errorf("oauth2: build backchannel logout request: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cache-Control", "no-store")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("oauth2: backchannel logout POST %s: %w", uri, err)
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("oauth2: backchannel logout POST %s returned status %d", uri, resp.StatusCode)
			// OpenID Connect Back-Channel Logout 1.0 section 2.8: 400 Bad Request
			// indicates the RP rejected the Logout Token; do not retry non-429 4xx.
			if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
				return lastErr
			}
		}

		if attempt < maxAttempts {
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return fmt.Errorf("oauth2: backchannel logout canceled during backoff: %w", ctx.Err())
			case <-timer.C:
			}
			backoff *= 2
		}
	}
	return lastErr
}

// ValidateBackChannelLogoutURI validates a client's backchannel_logout_uri at
// registration time (OpenID Connect Back-Channel Logout 1.0 section 2.2,
// https://openid.net/specs/openid-connect-backchannel-1_0.html#BCRegistration).
//
// Security rule (OIDC Back-Channel Logout 1.0 section 2.2, paraphrase): the URI
// must be absolute, must not include a fragment, and must use HTTPS (HTTP is
// permitted only for loopback hosts during local development/testing).
func ValidateBackChannelLogoutURI(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("backchannel_logout_uri must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("backchannel_logout_uri must be an absolute URI")
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("backchannel_logout_uri must not include a fragment")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("backchannel_logout_uri must use https (http is only allowed for loopback hosts)")
	default:
		return fmt.Errorf("backchannel_logout_uri must use https")
	}
}

// BuildLogoutTokenClaims constructs an OpenID Connect Back-Channel Logout 1.0
// section 2.4 Logout Token claims set
// (https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken).
//
// Normative requirements enforced:
//   - "iss", "aud", "iat", "exp", "jti", and "events" are always populated.
//   - At least one of "sub" or "sid" MUST be present.
//   - "events" contains {"http://schemas.openid.net/event/backchannel-logout": {}}.
//   - "nonce" is intentionally never set (prohibited by section 2.4).
func BuildLogoutTokenClaims(issuer, clientID, subject, sid, jti string, now, expires time.Time) (jwt.Claims, error) {
	issuer = strings.TrimSpace(issuer)
	clientID = strings.TrimSpace(clientID)
	subject = strings.TrimSpace(subject)
	sid = strings.TrimSpace(sid)
	jti = strings.TrimSpace(jti)

	if issuer == "" {
		return jwt.Claims{}, fmt.Errorf("oauth2: logout token issuer is required")
	}
	if clientID == "" {
		return jwt.Claims{}, fmt.Errorf("oauth2: logout token audience (client_id) is required")
	}
	if subject == "" && sid == "" {
		return jwt.Claims{}, fmt.Errorf("oauth2: logout token requires at least one of sub or sid")
	}
	if jti == "" {
		return jwt.Claims{}, fmt.Errorf("oauth2: logout token jti is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if expires.IsZero() {
		expires = now.Add(DefaultLogoutTokenTTL)
	}

	private := map[string]any{
		"events": map[string]any{
			BackChannelLogoutEvent: map[string]any{},
		},
	}
	if sid != "" {
		private["sid"] = sid
	}

	return jwt.Claims{
		Issuer:    issuer,
		Subject:   subject,
		Audience:  jwt.Audience{clientID},
		ExpiresAt: jwt.NewNumericDate(expires),
		IssuedAt:  jwt.NewNumericDate(now),
		ID:        jti,
		Private:   private,
	}, nil
}

// SignLogoutToken serializes and signs Logout Token claims as a compact JWS
// with explicit typ="logout+jwt" (OpenID Connect Back-Channel Logout 1.0
// section 2.4, https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken).
func SignLogoutToken(keys *jwa.KeySet, claims jwt.Claims) (string, error) {
	if keys == nil {
		return "", fmt.Errorf("oauth2: logout token key set is nil")
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("oauth2: encode logout token claims: %w", err)
	}
	return keys.SignCompact(jws.Header{Type: HeaderTypeLogoutJWT}, payload)
}

// VerifyLogoutToken validates a Back-Channel Logout Token according to OpenID
// Connect Back-Channel Logout 1.0 section 2.6
// (https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation).
//
// Validation steps enforced for Relying Parties:
//  1. Verify JWS signature using the OP's JWKS; reject alg="none" (RFC 8725).
//  2. Verify JWS "typ" header is "logout+jwt" when present.
//  3. Verify "iss" matches the expected OP issuer.
//  4. Verify "aud" contains the RP's client_id.
//  5. Verify "iat" is present and "exp" (if present) has not elapsed at now.
//  6. Verify "jti" is present and non-empty (RPs SHOULD also track jti for replay).
//  7. Verify at least one of "sub" or "sid" is present.
//  8. Verify "events" is a JSON object containing
//     "http://schemas.openid.net/event/backchannel-logout" mapped to an empty JSON object.
//  9. Reject any token containing a "nonce" claim (prevents ID Token confusion).
func VerifyLogoutToken(compact string, keys *jwa.KeySet, issuer, clientID string, now time.Time) (*jwt.Token, error) {
	if keys == nil {
		return nil, fmt.Errorf("%w: key set is nil", jwt.ErrInvalidToken)
	}
	compact = strings.TrimSpace(compact)
	if compact == "" {
		return nil, fmt.Errorf("%w: empty logout_token", jwt.ErrInvalidToken)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	tok, err := jwt.ParseAndVerify(compact, keys.VerifyOptions())
	if err != nil {
		return nil, err
	}
	if tok.Header.Algorithm == jwt.AlgorithmNone {
		return nil, jwt.ErrUnsecuredRejected
	}
	// OpenID Connect Back-Channel Logout 1.0 section 2.4 / RFC 8725 section 3.11:
	// require explicit "logout+jwt" media type when typ is present.
	if typ := strings.TrimSpace(tok.Header.Type); typ != "" && !strings.EqualFold(typ, HeaderTypeLogoutJWT) {
		return nil, fmt.Errorf("%w: unexpected typ %q", jwt.ErrInvalidToken, typ)
	}

	wantIss := strings.TrimRight(strings.TrimSpace(issuer), "/")
	gotIss := strings.TrimRight(tok.Claims.Issuer, "/")
	if wantIss == "" || gotIss != wantIss {
		return nil, fmt.Errorf("%w: got %q want %q", jwt.ErrInvalidIssuer, tok.Claims.Issuer, issuer)
	}
	if clientID = strings.TrimSpace(clientID); clientID == "" || !tok.Claims.Audience.Contains(clientID) {
		return nil, fmt.Errorf("%w: missing %q", jwt.ErrInvalidAudience, clientID)
	}
	if tok.Claims.IssuedAt == nil {
		return nil, fmt.Errorf("%w: missing iat", jwt.ErrInvalidToken)
	}
	if tok.Claims.ExpiresAt != nil && now.After(tok.Claims.ExpiresAt.Time) {
		return nil, jwt.ErrTokenExpired
	}
	if strings.TrimSpace(tok.Claims.ID) == "" {
		return nil, fmt.Errorf("%w: missing jti", jwt.ErrInvalidToken)
	}

	// OpenID Connect Back-Channel Logout 1.0 section 2.6:
	// a Logout Token MUST NOT contain a nonce claim.
	if _, hasNonce := tok.Claims.Private["nonce"]; hasNonce {
		return nil, fmt.Errorf("%w: logout token must not contain nonce", jwt.ErrInvalidToken)
	}

	sid := SessionIDFromClaims(tok.Claims)
	if strings.TrimSpace(tok.Claims.Subject) == "" && sid == "" {
		return nil, fmt.Errorf("%w: logout token must contain sub or sid", jwt.ErrInvalidToken)
	}

	// Validate "events" claim contains {"http://schemas.openid.net/event/backchannel-logout": {}}.
	rawEvents, ok := tok.Claims.Private["events"]
	if !ok {
		return nil, fmt.Errorf("%w: missing events claim", jwt.ErrInvalidToken)
	}
	events, ok := rawEvents.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: events claim must be a JSON object", jwt.ErrInvalidToken)
	}
	rawEventVal, ok := events[BackChannelLogoutEvent]
	if !ok {
		return nil, fmt.Errorf("%w: events claim missing %s", jwt.ErrInvalidToken, BackChannelLogoutEvent)
	}
	eventObj, ok := rawEventVal.(map[string]any)
	if !ok || len(eventObj) != 0 {
		return nil, fmt.Errorf("%w: %s event value must be an empty JSON object", jwt.ErrInvalidToken, BackChannelLogoutEvent)
	}

	return tok, nil
}
