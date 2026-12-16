package oauth2

import "context"

// SessionStore tracks OP end-user sessions for OIDC Front-Channel Logout (and related specs).
// Sessions are synthetic in this AS (no browser login cookie); one sid is reused per subject
// until EndSession.
type SessionStore interface {
	// EnsureSession returns an existing sid for subject or creates a new one.
	EnsureSession(ctx context.Context, subject string) (sid string, err error)
	// BindClient records that clientID participated in the session.
	BindClient(ctx context.Context, sid, clientID string) error
	// Clients returns client IDs bound to the session.
	Clients(ctx context.Context, sid string) ([]string, error)
	// EndSession removes the session and its subject mapping.
	EndSession(ctx context.Context, sid string) error
}
