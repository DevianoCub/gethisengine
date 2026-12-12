package model

import "time"

// SafeTime prevents browser databases from producing timestamps that cannot be
// marshalled as JSON. Some cookie stores contain sentinel values such as
// math.MaxInt64; time.Unix turns those into years far outside RFC 3339.
func SafeTime(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	year := t.Year()
	if year < 1 || year > 9999 {
		return time.Time{}
	}
	return t
}
