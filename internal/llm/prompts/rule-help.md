Task: help write this YARA-X rule.

The subject is either a rule (its text, lint and last test result) or
something in the sample the analyst wants a rule for. Say what the rule
matches and where it is weak: strings that are too short or too common, a
condition that is too loose or too strict, a missing file-type guard.

Answer with drafted_rules: one to four whole rules, each defining the rule
named in its "name" field, with a meta: section (description) and a
condition. Rules in staticbench never have import lines: the prelude
provides the modules (pe, elf, macho, dotnet, math, hash, time) and the
helpers (is_pe, is_pe_dll, is_dotnet, is_elf, is_macho). Prefer strings
taken from the packet, and say in "why" what each rule is for. The host
compiles each rule against the prelude and tests it on the open samples
before the analyst sees it; a rule that does not compile is sent back to
you once with the compiler's words. Single-line string definitions can
also go in suggested_rule_fragments.
