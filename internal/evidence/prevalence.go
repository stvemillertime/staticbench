package evidence

// Prevalence is how often a key occurs across the corpora.
type Prevalence struct {
	MalFiles  int   `json:"mal_files"`
	GoodFiles int   `json:"good_files"`
	MalTotal  int   `json:"mal_total"`
	GoodTotal int   `json:"good_total"`
	Gen       int64 `json:"gen"` // index generation it came from
	// Stale marks counts that may not reflect the current rule source: the
	// key's rule was added, edited or deleted since it was last indexed.
	// Badges show it as a dim "~".
	Stale bool `json:"stale,omitempty"`
	// Common marks a feature key on more samples than the index tracks
	// (index.CommonCap): its counts were frozen when it passed the cap and
	// are lower bounds. Badges show them with a "+".
	Common bool `json:"common,omitempty"`
}

// OSCount is one goodware folder's file count: the top-level folder
// under the goodware corpus root ("w11-vm", "linux"), prefixed with the
// corpus's name when there is more than one goodware corpus. A file at
// the root itself has OS "".
type OSCount struct {
	OS    string `json:"os"`
	Files int    `json:"files"`
}
