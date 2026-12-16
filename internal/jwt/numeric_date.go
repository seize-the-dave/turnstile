package jwt

import (
	"encoding/json"
	"fmt"
	"math"
	"time"
)

// NumericDate represents a JWT NumericDate value: seconds since
// 1970-01-01T00:00:00Z UTC ignoring leap seconds (RFC 7519 section 2,
// https://www.rfc-editor.org/rfc/rfc7519#section-2):
//
//	"A JSON numeric value representing the number of seconds from
//	1970-01-01T00:00:00Z UTC until the specified UTC date/time, ignoring
//	leap seconds."
type NumericDate struct {
	time.Time
}

// NewNumericDate returns a [NumericDate] truncated to whole UTC seconds, or
// nil if t is the zero [time.Time] (RFC 7519 section 2).
func NewNumericDate(t time.Time) *NumericDate {
	if t.IsZero() {
		return nil
	}
	return &NumericDate{Time: t.UTC().Truncate(time.Second)}
}

// Unix returns n as whole seconds since the Unix epoch, or 0 if n is nil.
func (n *NumericDate) Unix() int64 {
	if n == nil {
		return 0
	}
	return n.Time.Unix()
}

// MarshalJSON encodes n as an integer JSON number of Unix seconds, or JSON null
// if n is nil (RFC 7519 section 2).
func (n *NumericDate) MarshalJSON() ([]byte, error) {
	if n == nil {
		return []byte("null"), nil
	}
	return json.Marshal(n.Time.Unix())
}

// UnmarshalJSON decodes an integer or fractional JSON number (or null) into a
// UTC [NumericDate] (RFC 7519 section 2). Rejects NaN and Infinity.
func (n *NumericDate) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		n.Time = time.Time{}
		return nil
	}
	var v float64
	if err := json.Unmarshal(data, &v); err != nil {
		return fmt.Errorf("jwt: numeric date: %w", err)
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("jwt: numeric date: invalid value")
	}
	sec, frac := math.Modf(v)
	n.Time = time.Unix(int64(sec), int64(frac*1e9)).UTC()
	return nil
}
