// Package ruletest is the rule wizard's test half:
// one run scans the current sample and the rule's
// reference binaries, then the malware and goodware corpora through the
// corpus test scanner (internal/scan), and reports per rule the metrics
// (TP files, FP files by goodware category, scan time, atom quality),
// the goals with
// pass or fail, the unit tests of <rule>.test.toml, the near-miss report
// (from shadow rules: YARA-X reports matching rules only, M2 planning
// decision 6) and the redundancy check against the published rules'
// indexed match sets.
//
// Results stay in memory; nothing is written to index.db except a
// reference binary's membership in the references corpus (AddReference),
// which callers do on save. Samples are mapped read-only and scanned by
// YARA-X; nothing is executed.
package ruletest
