package memory

import (
	"context"
	"strings"
	"sync"

	"go-auth/internal/oauth2"
)

// SessionStore is an in-memory OP session index for front-channel logout.
type SessionStore struct {
	mu        sync.Mutex
	bySubject map[string]string         // subject -> sid
	bySID     map[string]*sessionRecord // sid -> record
}

type sessionRecord struct {
	subject string
	clients map[string]struct{}
}

// NewSessionStore returns an empty session store.
func NewSessionStore() *SessionStore {
	return &SessionStore{
		bySubject: make(map[string]string),
		bySID:     make(map[string]*sessionRecord),
	}
}

// EnsureSession implements oauth2.SessionStore.
func (s *SessionStore) EnsureSession(_ context.Context, subject string) (string, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return "", oauth2.NewError(oauth2.ErrServerError, "session subject is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if sid, ok := s.bySubject[subject]; ok {
		if _, exists := s.bySID[sid]; exists {
			return sid, nil
		}
		delete(s.bySubject, subject)
	}
	sid, err := oauth2.SecureRandomString(128)
	if err != nil {
		return "", oauth2.NewError(oauth2.ErrServerError, "failed to issue session id")
	}
	s.bySubject[subject] = sid
	s.bySID[sid] = &sessionRecord{
		subject: subject,
		clients: make(map[string]struct{}),
	}
	return sid, nil
}

// BindClient implements oauth2.SessionStore.
func (s *SessionStore) BindClient(_ context.Context, sid, clientID string) error {
	sid = strings.TrimSpace(sid)
	clientID = strings.TrimSpace(clientID)
	if sid == "" || clientID == "" {
		return oauth2.NewError(oauth2.ErrInvalidRequest, "sid and client_id are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.bySID[sid]
	if !ok {
		return oauth2.NewError(oauth2.ErrInvalidRequest, "unknown session")
	}
	rec.clients[clientID] = struct{}{}
	return nil
}

// Clients implements oauth2.SessionStore.
func (s *SessionStore) Clients(_ context.Context, sid string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.bySID[strings.TrimSpace(sid)]
	if !ok {
		return nil, nil
	}
	out := make([]string, 0, len(rec.clients))
	for id := range rec.clients {
		out = append(out, id)
	}
	return out, nil
}

// EndSession implements oauth2.SessionStore.
func (s *SessionStore) EndSession(_ context.Context, sid string) error {
	sid = strings.TrimSpace(sid)
	if sid == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.bySID[sid]
	if !ok {
		return nil
	}
	delete(s.bySID, sid)
	if cur, ok := s.bySubject[rec.subject]; ok && cur == sid {
		delete(s.bySubject, rec.subject)
	}
	return nil
}
