package memory

import (
	"context"
	"sync"
	"time"

	"go-auth/internal/oauth2"
)

// PARStore is a concurrency-safe in-memory RFC 9126 Pushed Authorization
// Request store (https://www.rfc-editor.org/rfc/rfc9126) implementing
// [oauth2.PARStore]. All methods acquire mu and defensively copy records.
type PARStore struct {
	mu   sync.Mutex
	recs map[string]*oauth2.PushedAuthorizationRequest
}

// NewPARStore returns an empty, concurrency-safe [*PARStore].
func NewPARStore() *PARStore {
	return &PARStore{recs: make(map[string]*oauth2.PushedAuthorizationRequest)}
}

// SavePAR implements [oauth2.PARStore] by storing a defensive copy of rec keyed
// by requestURI under mu.
func (s *PARStore) SavePAR(_ context.Context, requestURI string, rec *oauth2.PushedAuthorizationRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *rec
	cp.Resources = append([]string(nil), rec.Resources...)
	cp.AuthorizationDetails = oauth2.CloneAuthorizationDetails(rec.AuthorizationDetails)
	s.recs[requestURI] = &cp
	return nil
}

// ConsumePAR implements [oauth2.PARStore], atomically deleting requestURI under
// mu to enforce one-time use and rejecting expired entries.
//
// RFC 9126 section 4 (https://www.rfc-editor.org/rfc/rfc9126#section-4):
//
//	"Authorization servers SHOULD treat "request_uri" values as one-time
//	use but MAY allow for duplicate requests due to a user
//	reloading/refreshing their user agent. An expired "request_uri" MUST
//	be rejected as invalid."
func (s *PARStore) ConsumePAR(_ context.Context, requestURI string) (*oauth2.PushedAuthorizationRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.recs[requestURI]
	if !ok {
		return nil, oauth2.NewError(oauth2.ErrInvalidRequest, "invalid request_uri")
	}
	delete(s.recs, requestURI)
	if time.Now().After(rec.ExpiresAt) {
		return nil, oauth2.NewError(oauth2.ErrInvalidRequest, "request_uri expired")
	}
	cp := *rec
	cp.Resources = append([]string(nil), rec.Resources...)
	cp.AuthorizationDetails = oauth2.CloneAuthorizationDetails(rec.AuthorizationDetails)
	return &cp, nil
}
