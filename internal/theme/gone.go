package theme

// goneKeys are theme keys an older staticbench had. A theme file that
// sets one still loads, and the key is dropped: counts.fam coloured the
// count of malware families, which is no longer in the badge.
var goneKeys = map[string]bool{"counts.fam": true}
