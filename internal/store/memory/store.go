// Package memory provides in-memory OAuth 2.0 storage implementations for development and testing.
package memory

import (
	"context"
	"strings"
	"sync"
	"time"

	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
)

// ClientStore holds registered clients in memory.
type ClientStore struct {
	mu      sync.RWMutex
	clients map[string]*oauth2.Client
}

// NewClientStore returns an empty client store.
func NewClientStore() *ClientStore {
	return &ClientStore{clients: make(map[string]*oauth2.Client)}
}

// Register adds or replaces a client.
func (s *ClientStore) Register(c *oauth2.Client) {
	_ = s.SaveClient(context.Background(), c)
}

// SaveClient implements oauth2.ClientStore.
func (s *ClientStore) SaveClient(_ context.Context, c *oauth2.Client) error {
	if c == nil || c.ID == "" {
		return oauth2.NewError(oauth2.ErrInvalidClientMetadata, "client_id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *c
	cp.RedirectURIs = append([]string(nil), c.RedirectURIs...)
	cp.PostLogoutRedirectURIs = append([]string(nil), c.PostLogoutRedirectURIs...)
	cp.FrontChannelLogoutURI = c.FrontChannelLogoutURI
	cp.FrontChannelLogoutSessionRequired = c.FrontChannelLogoutSessionRequired
	cp.GrantTypes = append([]oauth2.GrantType(nil), c.GrantTypes...)
	cp.Scopes = append(oauth2.Scope(nil), c.Scopes...)
	cp.AccessTokenAudiences = append([]string(nil), c.AccessTokenAudiences...)
	cp.Resources = append([]string(nil), c.Resources...)
	cp.TLSClientCertificateThumbprints = append([]string(nil), c.TLSClientCertificateThumbprints...)
	cp.AuthorizationDetailTypes = append([]string(nil), c.AuthorizationDetailTypes...)
	cp.RequiredAMR = append([]string(nil), c.RequiredAMR...)
	cp.Contacts = append([]string(nil), c.Contacts...)
	cp.BackchannelTokenDeliveryMode = c.BackchannelTokenDeliveryMode
	cp.BackchannelUserCode = c.BackchannelUserCode
	if len(c.SecretHash) > 0 {
		cp.SecretHash = append([]byte(nil), c.SecretHash...)
	} else {
		cp.SecretHash = nil
	}
	if len(c.RegistrationAccessTokenHash) > 0 {
		cp.RegistrationAccessTokenHash = append([]byte(nil), c.RegistrationAccessTokenHash...)
	} else {
		cp.RegistrationAccessTokenHash = nil
	}
	s.clients[c.ID] = &cp
	return nil
}

// DeleteClient implements oauth2.ClientStore.
func (s *ClientStore) DeleteClient(_ context.Context, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.clients, clientID)
	return nil
}

// GetClient implements oauth2.ClientStore.
func (s *ClientStore) GetClient(_ context.Context, clientID string) (*oauth2.Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.clients[clientID]
	if !ok {
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "unknown client")
	}
	cp := *c
	cp.RedirectURIs = append([]string(nil), c.RedirectURIs...)
	cp.PostLogoutRedirectURIs = append([]string(nil), c.PostLogoutRedirectURIs...)
	cp.FrontChannelLogoutURI = c.FrontChannelLogoutURI
	cp.FrontChannelLogoutSessionRequired = c.FrontChannelLogoutSessionRequired
	cp.GrantTypes = append([]oauth2.GrantType(nil), c.GrantTypes...)
	cp.Scopes = append(oauth2.Scope(nil), c.Scopes...)
	cp.AccessTokenAudiences = append([]string(nil), c.AccessTokenAudiences...)
	cp.Resources = append([]string(nil), c.Resources...)
	cp.TLSClientCertificateThumbprints = append([]string(nil), c.TLSClientCertificateThumbprints...)
	cp.AuthorizationDetailTypes = append([]string(nil), c.AuthorizationDetailTypes...)
	cp.RequiredAMR = append([]string(nil), c.RequiredAMR...)
	cp.Contacts = append([]string(nil), c.Contacts...)
	cp.BackchannelTokenDeliveryMode = c.BackchannelTokenDeliveryMode
	cp.BackchannelUserCode = c.BackchannelUserCode
	if len(c.SecretHash) > 0 {
		cp.SecretHash = append([]byte(nil), c.SecretHash...)
	}
	if len(c.RegistrationAccessTokenHash) > 0 {
		cp.RegistrationAccessTokenHash = append([]byte(nil), c.RegistrationAccessTokenHash...)
	}
	return &cp, nil
}

type codeEntry struct {
	rec       *oauth2.AuthorizationCode
	plainHash []byte
}

// CodeStore stores authorization codes.
type CodeStore struct {
	mu    sync.Mutex
	codes map[string]codeEntry // keyed by hash of plain code
}

// NewCodeStore returns an empty code store.
func NewCodeStore() *CodeStore {
	return &CodeStore{codes: make(map[string]codeEntry)}
}

// SaveCode implements oauth2.CodeStore.
func (s *CodeStore) SaveCode(_ context.Context, plainCode string, rec *oauth2.AuthorizationCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := string(oauth2.HashToken(plainCode))
	s.codes[key] = codeEntry{rec: rec, plainHash: oauth2.HashToken(plainCode)}
	return nil
}

// ConsumeCode implements oauth2.CodeStore.
func (s *CodeStore) ConsumeCode(_ context.Context, plainCode string) (*oauth2.AuthorizationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := string(oauth2.HashToken(plainCode))
	ent, ok := s.codes[key]
	if !ok {
		return nil, oauth2.NewError(oauth2.ErrInvalidGrant, "invalid authorization code")
	}
	delete(s.codes, key)
	if time.Now().After(ent.rec.ExpiresAt) {
		return nil, oauth2.NewError(oauth2.ErrInvalidGrant, "authorization code expired")
	}
	return ent.rec, nil
}

// TokenStore stores access and refresh tokens and code issue records.
type TokenStore struct {
	mu sync.Mutex

	access  map[string]*oauth2.AccessToken
	refresh map[string]*oauth2.RefreshToken
	issued  map[string]oauth2.CodeIssueRecord
}

// NewTokenStore returns an empty token store.
func NewTokenStore() *TokenStore {
	return &TokenStore{
		access:  make(map[string]*oauth2.AccessToken),
		refresh: make(map[string]*oauth2.RefreshToken),
		issued:  make(map[string]oauth2.CodeIssueRecord),
	}
}

func accessKey(plain string) string { return string(oauth2.HashToken(plain)) }

// SaveAccessToken implements oauth2.TokenStore.
func (s *TokenStore) SaveAccessToken(_ context.Context, plainToken string, rec *oauth2.AccessToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.access[accessKey(plainToken)] = rec
	return nil
}

// SaveRefreshToken implements oauth2.TokenStore.
func (s *TokenStore) SaveRefreshToken(_ context.Context, plainToken string, rec *oauth2.RefreshToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh[accessKey(plainToken)] = rec
	return nil
}

// GetRefreshToken implements oauth2.TokenStore.
func (s *TokenStore) GetRefreshToken(_ context.Context, plainToken string) (*oauth2.RefreshToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.refresh[accessKey(plainToken)]
	if !ok {
		return nil, oauth2.NewError(oauth2.ErrInvalidGrant, "invalid refresh token")
	}
	if time.Now().After(rec.ExpiresAt) {
		delete(s.refresh, accessKey(plainToken))
		return nil, oauth2.NewError(oauth2.ErrInvalidGrant, "refresh token expired")
	}
	return rec, nil
}

// DeleteRefreshToken implements oauth2.TokenStore.
func (s *TokenStore) DeleteRefreshToken(_ context.Context, plainToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.refresh, accessKey(plainToken))
	return nil
}

// RevokeByAccessTokenHash implements oauth2.TokenStore.
func (s *TokenStore) RevokeByAccessTokenHash(_ context.Context, accessHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revokeAccessHashLocked(string(accessHash))
}

func (s *TokenStore) revokeAccessHashLocked(key string) error {
	rec, ok := s.access[key]
	if ok && len(rec.RefreshTokenHash) > 0 {
		delete(s.refresh, string(rec.RefreshTokenHash))
	}
	delete(s.access, key)
	return nil
}

// RevokeByRefreshTokenHash implements oauth2.TokenStore.
func (s *TokenStore) RevokeByRefreshTokenHash(_ context.Context, refreshHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revokeRefreshHashLocked(string(refreshHash))
}

func (s *TokenStore) revokeRefreshHashLocked(rh string) error {
	if _, ok := s.refresh[rh]; ok {
		delete(s.refresh, rh)
		for k, v := range s.access {
			if string(v.RefreshTokenHash) == rh {
				delete(s.access, k)
			}
		}
	}
	return nil
}

// RevokeToken implements oauth2.TokenStore.
func (s *TokenStore) RevokeToken(_ context.Context, plainToken string, hint oauth2.TokenTypeHint, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := accessKey(plainToken)

	tryAccess := func() {
		rec, ok := s.access[key]
		if !ok || rec.ClientID != clientID {
			return
		}
		_ = s.revokeAccessHashLocked(key)
	}
	tryRefresh := func() {
		rec, ok := s.refresh[key]
		if !ok || rec.ClientID != clientID {
			return
		}
		_ = s.revokeRefreshHashLocked(key)
	}

	switch hint {
	case oauth2.TokenTypeHintRefreshToken:
		tryRefresh()
		tryAccess()
	default:
		tryAccess()
		tryRefresh()
	}
	return nil
}

// IntrospectToken implements oauth2.TokenStore.
func (s *TokenStore) IntrospectToken(_ context.Context, plainToken string, hint oauth2.TokenTypeHint, now time.Time) (oauth2.IntrospectionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := accessKey(plainToken)
	inactive := oauth2.IntrospectionResult{Active: false}

	tryAccess := func() (oauth2.IntrospectionResult, bool) {
		rec, ok := s.access[key]
		if !ok {
			return inactive, false
		}
		if now.After(rec.ExpiresAt) {
			return inactive, true
		}
		return introspectionFromAccess(rec), true
	}
	tryRefresh := func() (oauth2.IntrospectionResult, bool) {
		rec, ok := s.refresh[key]
		if !ok {
			return inactive, false
		}
		if now.After(rec.ExpiresAt) {
			return inactive, true
		}
		return introspectionFromRefresh(rec), true
	}

	switch hint {
	case oauth2.TokenTypeHintRefreshToken:
		if res, ok := tryRefresh(); ok {
			return res, nil
		}
		if res, ok := tryAccess(); ok {
			return res, nil
		}
	default:
		if res, ok := tryAccess(); ok {
			return res, nil
		}
		if res, ok := tryRefresh(); ok {
			return res, nil
		}
	}
	return inactive, nil
}

func introspectionFromAccess(rec *oauth2.AccessToken) oauth2.IntrospectionResult {
	tokenType := "Bearer"
	var cnf *jwt.Confirmation
	switch {
	case rec.ConfirmationJKT != "":
		tokenType = oauth2.TokenTypeDPoP
		cnf = jwt.ConfirmationJKT(rec.ConfirmationJKT)
	case rec.ConfirmationX5TS256 != "":
		cnf = &jwt.Confirmation{X5TSHA256: rec.ConfirmationX5TS256}
	}
	res := oauth2.IntrospectionResult{
		Active:               true,
		Scope:                rec.Scope.String(),
		ClientID:             rec.ClientID,
		Username:             rec.ResourceOwner,
		Sub:                  rec.ResourceOwner,
		Aud:                  append([]string(nil), rec.Resources...),
		TokenType:            tokenType,
		Exp:                  rec.ExpiresAt.Unix(),
		Iat:                  rec.IssuedAt.Unix(),
		Confirmation:         cnf,
		AuthorizationDetails: oauth2.CloneAuthorizationDetails(rec.AuthorizationDetails),
		ACR:                  rec.ACR,
	}
	if !rec.AuthTime.IsZero() {
		res.AuthTime = rec.AuthTime.Unix()
	}
	if rec.ActorSubject != "" {
		res.Act = map[string]any{"sub": rec.ActorSubject}
	}
	return res
}

func introspectionFromRefresh(rec *oauth2.RefreshToken) oauth2.IntrospectionResult {
	var cnf *jwt.Confirmation
	switch {
	case rec.ConfirmationJKT != "":
		cnf = jwt.ConfirmationJKT(rec.ConfirmationJKT)
	case rec.ConfirmationX5TS256 != "":
		cnf = &jwt.Confirmation{X5TSHA256: rec.ConfirmationX5TS256}
	}
	res := oauth2.IntrospectionResult{
		Active:               true,
		Scope:                rec.Scope.String(),
		ClientID:             rec.ClientID,
		Username:             rec.ResourceOwner,
		Sub:                  rec.ResourceOwner,
		TokenType:            "refresh_token",
		Exp:                  rec.ExpiresAt.Unix(),
		Iat:                  rec.IssuedAt.Unix(),
		Confirmation:         cnf,
		AuthorizationDetails: oauth2.CloneAuthorizationDetails(rec.AuthorizationDetails),
		ACR:                  rec.ACR,
	}
	if !rec.AuthTime.IsZero() {
		res.AuthTime = rec.AuthTime.Unix()
	}
	return res
}

// RevokeClientTokens implements oauth2.TokenStore.
func (s *TokenStore) RevokeClientTokens(_ context.Context, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, rec := range s.access {
		if rec.ClientID == clientID {
			delete(s.access, k)
		}
	}
	for k, rec := range s.refresh {
		if rec.ClientID == clientID {
			delete(s.refresh, k)
		}
	}
	return nil
}

// RevokeByResourceOwner implements oauth2.TokenStore.
func (s *TokenStore) RevokeByResourceOwner(_ context.Context, subject, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, rec := range s.access {
		if rec.ResourceOwner != subject {
			continue
		}
		if clientID != "" && rec.ClientID != clientID {
			continue
		}
		delete(s.access, k)
	}
	for k, rec := range s.refresh {
		if rec.ResourceOwner != subject {
			continue
		}
		if clientID != "" && rec.ClientID != clientID {
			continue
		}
		delete(s.refresh, k)
	}
	return nil
}

// MarkCodeIssued implements oauth2.TokenStore.
func (s *TokenStore) MarkCodeIssued(_ context.Context, codePlain string, rec oauth2.CodeIssueRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issued[string(oauth2.HashToken(codePlain))] = rec
	return nil
}

// GetCodeIssue implements oauth2.TokenStore.
func (s *TokenStore) GetCodeIssue(_ context.Context, codePlain string) (*oauth2.CodeIssueRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.issued[string(oauth2.HashToken(codePlain))]
	if !ok {
		return nil, false, nil
	}
	cp := rec
	return &cp, true, nil
}

// FixedAuthenticator grants access for a fixed resource owner (demo / tests).
// When AMR is empty, authentication is reported as password-based (RFC 8176 "pwd").
// When ACR is empty and acr_values are requested, the first requested value is used (demo step-up).
type FixedAuthenticator struct {
	Owner    string
	Deny     bool
	AMR      []string
	ACR      string
	AuthTime time.Time // optional; zero means "just authenticated"
}

// Authenticate implements oauth2.ResourceOwnerAuthenticator.
func (a FixedAuthenticator) Authenticate(_ context.Context, req oauth2.AuthenticationRequest) (oauth2.AuthenticationResult, error) {
	if a.Deny {
		return oauth2.AuthenticationResult{Denied: true}, nil
	}
	owner := a.Owner
	if owner == "" {
		owner = "user@example.com"
	}
	amr := oauth2.NormalizeAMR(a.AMR)
	if len(amr) == 0 {
		amr = []string{oauth2.AMRPassword}
	}
	acr := strings.TrimSpace(a.ACR)
	if acr == "" && len(req.ACRValues) > 0 {
		acr = req.ACRValues[0]
	} else if acr == "" {
		acr = oauth2.ACRBronze
	}
	return oauth2.AuthenticationResult{
		Subject:  owner,
		AMR:      amr,
		ACR:      acr,
		AuthTime: a.AuthTime,
	}, nil
}
