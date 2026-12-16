package memory

import (
	"context"
	"sync"
	"time"

	"go-auth/internal/oauth2"
)

type cibaEntry struct {
	rec      *oauth2.CIBAAuthenticationRequest
	lastPoll time.Time
}

// CIBAStore is a concurrency-safe in-memory store for OpenID Connect CIBA Core
// 1.0 backchannel authentication requests
// (https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html),
// implementing [oauth2.CIBAStore].
//
// Requests are keyed by SHA-256 hash of auth_req_id, all methods acquire mu,
// and returned records are defensively cloned.
type CIBAStore struct {
	mu   sync.Mutex
	byID map[string]*cibaEntry
}

// NewCIBAStore returns an empty, concurrency-safe [*CIBAStore].
func NewCIBAStore() *CIBAStore {
	return &CIBAStore{byID: make(map[string]*cibaEntry)}
}

// SaveAuthReq implements [oauth2.CIBAStore] by storing a defensive clone of
// rec keyed by the SHA-256 digest of authReqIDPlain under mu.
func (s *CIBAStore) SaveAuthReq(_ context.Context, authReqIDPlain string, rec *oauth2.CIBAAuthenticationRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID[cibaKey(authReqIDPlain)] = &cibaEntry{rec: cloneCIBA(rec)}
	return nil
}

// GetByAuthReqID implements [oauth2.CIBAStore] by returning a defensive clone
// of the request under mu, or [oauth2.ErrInvalidGrant] if unknown.
func (s *CIBAStore) GetByAuthReqID(_ context.Context, authReqIDPlain string) (*oauth2.CIBAAuthenticationRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byID[cibaKey(authReqIDPlain)]
	if !ok {
		return nil, oauth2.NewError(oauth2.ErrInvalidGrant, "invalid auth_req_id")
	}
	return cloneCIBA(ent.rec), nil
}

// ApproveAuthReq implements [oauth2.CIBAStore] by marking the request approved
// with the authenticated subject, AMR (RFC 8176), ACR (RFC 9470), and authTime
// under mu. Rejects unknown/consumed IDs with [oauth2.ErrInvalidGrant] and
// expired IDs with [oauth2.ErrExpiredToken].
func (s *CIBAStore) ApproveAuthReq(_ context.Context, authReqIDPlain, resourceOwner string, amr []string, acr string, authTime time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byID[cibaKey(authReqIDPlain)]
	if !ok || ent.rec.Consumed {
		return oauth2.NewError(oauth2.ErrInvalidGrant, "invalid auth_req_id")
	}
	if time.Now().After(ent.rec.ExpiresAt) {
		return oauth2.NewError(oauth2.ErrExpiredToken, "auth_req_id expired")
	}
	ent.rec.Approved = true
	ent.rec.Denied = false
	ent.rec.ResourceOwner = resourceOwner
	ent.rec.AMR = append([]string(nil), amr...)
	ent.rec.ACR = acr
	ent.rec.AuthTime = authTime
	return nil
}

// DenyAuthReq implements [oauth2.CIBAStore] by marking the request denied
// under mu so subsequent token polls return access_denied.
func (s *CIBAStore) DenyAuthReq(_ context.Context, authReqIDPlain string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byID[cibaKey(authReqIDPlain)]
	if !ok {
		return oauth2.NewError(oauth2.ErrInvalidGrant, "invalid auth_req_id")
	}
	ent.rec.Denied = true
	ent.rec.Approved = false
	return nil
}

// RecordPoll implements [oauth2.CIBAStore] under mu, enforcing the minimum
// polling interval per OpenID Connect CIBA Core 1.0 section 10.2
// (https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.2):
// polling too frequently increments the interval by 5 seconds and signals
// slow_down (paraphrase).
func (s *CIBAStore) RecordPoll(_ context.Context, authReqIDPlain string, now time.Time) (time.Duration, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byID[cibaKey(authReqIDPlain)]
	if !ok {
		return 0, false, oauth2.NewError(oauth2.ErrInvalidGrant, "invalid auth_req_id")
	}
	interval := ent.rec.PollInterval
	if !ent.lastPoll.IsZero() && now.Before(ent.lastPoll.Add(interval)) {
		ent.rec.PollInterval += 5 * time.Second
		return ent.rec.PollInterval, true, nil
	}
	ent.lastPoll = now
	return ent.rec.PollInterval, false, nil
}

// ConsumeAuthReq implements [oauth2.CIBAStore] by marking the request consumed
// under mu to prevent replay of an already-exchanged auth_req_id.
func (s *CIBAStore) ConsumeAuthReq(_ context.Context, authReqIDPlain string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byID[cibaKey(authReqIDPlain)]
	if !ok {
		return oauth2.NewError(oauth2.ErrInvalidGrant, "invalid auth_req_id")
	}
	ent.rec.Consumed = true
	return nil
}

func cibaKey(plain string) string { return string(oauth2.HashToken(plain)) }

func cloneCIBA(rec *oauth2.CIBAAuthenticationRequest) *oauth2.CIBAAuthenticationRequest {
	if rec == nil {
		return nil
	}
	cp := *rec
	cp.Scope = append(oauth2.Scope(nil), rec.Scope...)
	cp.Resources = append([]string(nil), rec.Resources...)
	cp.AMR = append([]string(nil), rec.AMR...)
	return &cp
}
