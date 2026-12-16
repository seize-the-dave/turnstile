package oauth2

import "time"

// Clock supplies the current time to authorization server services so token
// expiry, skew, and polling intervals can be tested deterministically.
// Implementations must be safe for concurrent use by multiple goroutines.
type Clock interface {
	// Now returns the current instant.
	Now() time.Time
}

// RealClock implements Clock using time.Now from the system clock.
// It is stateless and safe for concurrent use.
type RealClock struct{}

// Now returns the current system time.
func (RealClock) Now() time.Time {
	return time.Now()
}
