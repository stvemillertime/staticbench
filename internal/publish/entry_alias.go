// The library's row types are the leaf entry's (ADR 0003): the names
// below keep publish's callers as they were. Their declarations and
// documentation are in entry.
package publish

import "staticbench/internal/publish/entry"

type (
	Entry   = entry.Entry
	Pending = entry.Pending
	Profile = entry.Profile
	State   = entry.State
	Status  = entry.Status
	Where   = entry.Where
)

const (
	Draft           = entry.Draft
	Off             = entry.Off
	Published       = entry.Published
	StateFail       = entry.StateFail
	StateIncomplete = entry.StateIncomplete
	StateNever      = entry.StateNever
	StatePass       = entry.StatePass
	StateStale      = entry.StateStale
	StateUntested   = entry.StateUntested
)
