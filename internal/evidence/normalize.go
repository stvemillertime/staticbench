package evidence

import (
	"strconv"
	"strings"
)

// featureNormalizers is the table NormalizeFeatureValue consults by exact
// path. It grows in M1 as YARA-X module paths are mapped.
//
// Timestamps are every YARA-X module field marked fmt = "t" in its .proto,
// plus lnk's *_time fields (unix seconds without the marker);
// TestTimestampPathsMatchProtos (internal/engine/adapters) keeps the list
// in step with the vendored protos. Mach-O paths are the folded form
// (macho.file.* is keyed as macho.*).
var featureNormalizers = map[string]func(string) string{
	"pe.imports":                             lowerDLLPart, // "KERNEL32.dll!VirtualAlloc" -> "kernel32.dll!VirtualAlloc"
	"pe.dll_name":                            strings.ToLower,
	"pe.import_details.library_name":         strings.ToLower,
	"pe.delayed_import_details.library_name": strings.ToLower,
}

// TimestampPaths are the feature paths whose values are unix seconds and
// are bucketed to the month.
var TimestampPaths = []string{
	"lnk.access_time",
	"lnk.creation_time",
	"lnk.write_time",
	"macho.dylibs.timestamp",
	"pe.export_timestamp",
	"pe.resource_timestamp",
	"pe.signatures.certificates.not_after",
	"pe.signatures.certificates.not_before",
	"pe.signatures.countersignatures.chain.not_after",
	"pe.signatures.countersignatures.chain.not_before",
	"pe.signatures.countersignatures.sign_time",
	"pe.signatures.not_after",
	"pe.signatures.not_before",
	"pe.signatures.signer_info.chain.not_after",
	"pe.signatures.signer_info.chain.not_before",
	"pe.timestamp",
}

func init() {
	// A native parser's row of such a field (sb.pe.resource_timestamp) is
	// a time too when it mirrors nothing: a value YARA-X does not hold.
	for _, p := range TimestampPaths {
		featureNormalizers[p] = monthBucket
		featureNormalizers["sb."+p] = monthBucket
	}
}

// NormalizeFeatureValue trims v and applies the per-path rule, if any:
// lowercased DLL names, timestamps bucketed to the month.
func NormalizeFeatureValue(path, v string) string {
	v = strings.TrimSpace(v)
	if f, ok := featureNormalizers[path]; ok {
		return f(v)
	}
	return v
}

// lowerDLLPart lowercases the library half of "lib!func"; function names are
// case-sensitive and kept.
func lowerDLLPart(v string) string {
	lib, fn, ok := strings.Cut(v, "!")
	if !ok {
		return strings.ToLower(v)
	}
	return strings.ToLower(lib) + "!" + fn
}

// monthBucket turns unix seconds into "YYYY-MM" (UTC). Non-numeric values are
// returned unchanged.
func monthBucket(v string) string {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return v
	}
	return Month(n)
}
