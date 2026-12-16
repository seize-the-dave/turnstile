package oauth2

import "context"

// SessionStore tracks OpenID Provider end-user sessions ("sid") and the Relying
// Parties participating in each session for OpenID Connect Front-Channel Logout
// 1.0 (https://openid.net/specs/openid-connect-frontchannel-1_0.html#OPLogout).
//
// Sessions are synthetic in this authorization server (no browser login cookie):
// a single sid is reused per authenticated subject until EndSession is called.
// Implementations must be safe for concurrent use by multiple goroutines.
type SessionStore interface {
	// EnsureSession returns an existing sid for subject or creates and persists
	// a new one.
	EnsureSession(ctx context.Context, subject string) (sid string, err error)
	// BindClient records that clientID received an ID Token bound to sid.
	BindClient(ctx context.Context, sid, clientID string) error
	// Clients returns the client IDs bound to sid so logout can notify each RP.
	Clients(ctx context.Context, sid string) ([]string, error)
	// EndSession removes sid and its subject mapping upon logout.
	EndSession(ctx context.Context, sid string) error
}
