// Package rulesets loads, compiles and caches YARA-X rule sets, keeps the
// index's ruleset/rule tables in step with them, and pools scanners over
// the compiled rules.
//
// A rule set is a directory under rulesets/. Every rule set compiles into
// one YARA-X namespace named after it: the prelude first, then each rule
// file as its own source. Rules never carry imports; import lines in rule
// files are blanked before compiling and reported as Notes.
package rulesets
