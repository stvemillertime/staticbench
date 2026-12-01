package cart

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"staticbench/internal/engine/yarax/modschema"
	"staticbench/internal/evidence"
)

// featureItem turns a feature key into a module condition. A bytes
// field's condition compares the bytes the sample has: the evidence's
// Meta["raw"] when the key's value does not give them back (fix/
// feature-bytes), else modschema.RawBytes of the value.
func featureItem(it Item, k evidence.Key, ev *evidence.Evidence, env Env) Item {
	it.Kind = KindFeature
	it.Short = k.Path[strings.LastIndexByte(k.Path, '.')+1:]
	var raw []byte
	if ev != nil {
		if h, ok := ev.Meta["raw"]; ok {
			raw, _ = hex.DecodeString(h)
		}
	}
	cond, module, err := featureCondition(k.Path, k.Value, raw)
	if err != "" {
		it.Problem = err
		return it
	}
	it.Snippet = cond
	for _, m := range conditionModules(k.Path, module) {
		if !slices.Contains(env.Imports, m) {
			it.Warn = fmt.Sprintf("module %s is not imported by the prelude (add it to _global/prelude.yar)", m)
			break
		}
	}
	return it
}

// conditionModules are the modules a feature's condition names: its own,
// and hash for the Rich hash (hash.md5 of a pe field).
func conditionModules(path, module string) []string {
	if path == RichHashPath {
		return []string{module, "hash"}
	}
	return []string{module}
}

// The Rich header facts only staticbench's PE parser makes
// (internal/parsers/pe/rich.go). Two of them say something YARA-X can
// test, so they are conditions like any module field:
//
//   - the Rich hash is the md5 of the decoded header, YARA-X's
//     pe.rich_signature.clear_data;
//   - a tool is "<id>:<build>", YARA-X's pe.rich_signature.toolid(id,
//     build), which counts the entries with both.
//
// Confirmed with yr 1.23.0 on a real PE (9645c44d…81f1): both match with
// the file's own values and neither with another hash or build.
// checksum_valid is staticbench's recomputation of the key and has no
// YARA-X form.
const (
	RichHashPath     = "sb.pe.rich.hash"
	RichToolPath     = "sb.pe.rich.tool"
	RichChecksumPath = "sb.pe.rich.checksum_valid"
)

// richCondition is the condition of one of the parser's Rich facts.
func richCondition(path, value string) (cond, module, err string) {
	switch path {
	case RichHashPath:
		if b, e := hex.DecodeString(value); e != nil || len(b) != 16 {
			return "", "pe", path + ": " + strconv.Quote(value) + " is not an md5"
		}
		return "hash.md5(pe.rich_signature.clear_data) == " + Quote([]byte(strings.ToLower(value))), "pe", ""
	case RichToolPath:
		id, build, ok := strings.Cut(value, ":")
		i, e1 := strconv.ParseUint(id, 10, 16)
		b, e2 := strconv.ParseUint(build, 10, 16)
		if !ok || e1 != nil || e2 != nil {
			return "", "pe", path + ": " + strconv.Quote(value) + " is not <tool id>:<build>"
		}
		return fmt.Sprintf("pe.rich_signature.toolid(%d, %d) > 0", i, b), "pe", ""
	}
	return "", "sb", path + " is staticbench's own check of the Rich header's key and has no YARA-X field: it cannot be a rule's condition"
}

// lowered are the paths whose values the key grammar lowercases
// (evidence.NormalizeFeatureValue), so the condition compares without
// case.
var lowered = map[string]bool{
	"pe.dll_name":                            true,
	"pe.import_details.library_name":         true,
	"pe.delayed_import_details.library_name": true,
}

// keywords are the YARA-X words a loop variable cannot be.
var keywords = map[string]bool{
	"all": true, "and": true, "any": true, "ascii": true, "at": true, "base64": true, "base64wide": true,
	"condition": true, "contains": true, "defined": true, "endswith": true, "entrypoint": true, "false": true,
	"filesize": true, "for": true, "fullword": true, "global": true, "icontains": true, "iendswith": true,
	"iequals": true, "import": true, "in": true, "include": true, "istartswith": true, "matches": true,
	"meta": true, "nocase": true, "none": true, "not": true, "of": true, "or": true, "private": true,
	"rule": true, "startswith": true, "strings": true, "them": true, "true": true, "wide": true, "with": true,
	"xor": true,
}

// FeatureCondition is the YARA-X condition that holds when a file has the
// feature path=value, and the module it needs. Array fields elided from
// the path become "for any" loops (the schema says where they were);
// derived paths (pe.imphash, pe.imports, pe.version_info) map to their
// functions; month-bucketed timestamps become a range. Parser-only sb.*
// features have no YARA-X field: err says so, but for the Rich hash and
// a Rich tool, which YARA-X can test (richCondition).
//
// A bytes field compares the bytes YARA-X holds, not the key's text: a
// UTF-16 name is written as its UTF-16LE bytes, a blob's hex as its bytes
// (modschema.RawBytes).
func FeatureCondition(path, value string) (cond, module, err string) {
	return featureCondition(path, value, nil)
}

// featureCondition is FeatureCondition with the raw bytes of a bytes
// field, when they are known; nil derives them from value.
func featureCondition(path, value string, raw []byte) (cond, module, err string) {
	module, _, _ = strings.Cut(path, ".")
	switch path {
	case "pe.imphash":
		return "pe.imphash() == " + Quote([]byte(value)), "pe", ""
	case "pe.imports":
		lib, fn, hasFn := strings.Cut(value, "!")
		switch {
		case !hasFn:
			return "pe.imports(" + Quote([]byte(lib)) + ") > 0", "pe", ""
		case strings.HasPrefix(fn, "ord"):
			if n, e := strconv.ParseUint(fn[3:], 10, 16); e == nil {
				return fmt.Sprintf("pe.imports(%s, %d)", Quote([]byte(lib)), n), "pe", ""
			}
		}
		return fmt.Sprintf("pe.imports(%s, %s)", Quote([]byte(lib)), Quote([]byte(fn))), "pe", ""
	case "pe.version_info":
		name, v, ok := strings.Cut(value, "=")
		if !ok {
			return "", module, "pe.version_info value has no name"
		}
		return fmt.Sprintf("pe.version_info[%s] == %s", Quote([]byte(name)), Quote([]byte(v))), "pe", ""
	case RichHashPath, RichToolPath, RichChecksumPath:
		return richCondition(path, value)
	}
	if module == "plugin" {
		name, _, _ := strings.Cut(strings.TrimPrefix(path, "plugin."), ".")
		return "", module, path + " comes from the plugin " + name + " and has no YARA-X field: put its bytes in the cart instead"
	}
	if module == "sb" {
		return "", module, path + " comes from staticbench's own parser and has no YARA-X field: put its bytes in the cart instead"
	}
	sch, e := modschema.ModuleSchema()
	if e != nil {
		return "", module, "module schema: " + e.Error()
	}
	mod, steps, ok := sch.Resolve(path)
	if !ok {
		return "", module, path + " is not a YARA-X module field"
	}
	leaf := steps[len(steps)-1]
	var (
		b     strings.Builder
		open  int
		names = map[string]int{}
	)
	prefix := mod.Name
	loop := func(field string) string {
		v := strings.TrimSuffix(field, "s")
		if v == field || v == "" || keywords[v] {
			v = field + "_i" // "imports" would loop over "import", a keyword
		}
		names[v]++
		if n := names[v]; n > 1 {
			v += strconv.Itoa(n)
		}
		fmt.Fprintf(&b, "for any %s in %s.%s : (", v, prefix, field)
		open++
		return v
	}
	for _, f := range steps[:len(steps)-1] {
		if f.Repeated {
			prefix = loop(f.Name)
		} else {
			prefix += "." + f.Name
		}
	}
	subject := prefix + "." + leaf.Name
	if leaf.Repeated {
		subject = loop(leaf.Name)
	}
	cmpr, e2 := compare(mod, leaf, path, subject, value, raw)
	if e2 != "" {
		return "", module, e2
	}
	b.WriteString(cmpr)
	b.WriteString(strings.Repeat(")", open))
	return b.String(), module, ""
}

// compare is "subject <op> value" for the leaf's type.
func compare(mod *modschema.Module, leaf modschema.Field, path, subject, value string, raw []byte) (string, string) {
	switch leaf.Type {
	case modschema.TypeBytes:
		if raw == nil {
			raw = modschema.RawBytes(path, value)
		}
		return subject + " == " + Quote(raw), ""
	case modschema.TypeString:
		if lowered[path] {
			return subject + " iequals " + Quote([]byte(value)), ""
		}
		return subject + " == " + Quote([]byte(value)), ""
	case modschema.TypeInt:
		if slices.Contains(evidence.TimestampPaths, path) {
			if t, ok := evidence.ParseMonth(value); ok {
				return fmt.Sprintf("(%s >= %d and %s < %d)", subject, t.Unix(), subject, t.AddDate(0, 1, 0).Unix()), ""
			}
		}
		if _, err := strconv.ParseInt(value, 10, 64); err != nil {
			if _, err := strconv.ParseUint(value, 10, 64); err != nil {
				return "", fmt.Sprintf("%s: %q is not an integer", path, value)
			}
		}
		return subject + " == " + value, ""
	case modschema.TypeFloat:
		if _, err := strconv.ParseFloat(value, 64); err != nil {
			return "", fmt.Sprintf("%s: %q is not a number", path, value)
		}
		return subject + " == " + value, ""
	case modschema.TypeBool:
		switch value {
		case "true":
			return subject, ""
		case "false":
			return "not " + subject, ""
		}
		return "", fmt.Sprintf("%s: %q is not a boolean", path, value)
	case modschema.TypeEnum:
		if _, err := strconv.ParseInt(value, 10, 64); err == nil {
			return subject + " == " + value, ""
		}
		en := mod.Enums[leaf.TypeName]
		if en == nil || !en.Values[value] {
			return "", fmt.Sprintf("%s: %q is not a %s value", path, value, leaf.TypeName)
		}
		if en.Inline {
			return subject + " == " + mod.Name + "." + value, ""
		}
		return subject + " == " + mod.Name + "." + en.Name + "." + value, ""
	}
	return "", path + " is not a value field"
}
