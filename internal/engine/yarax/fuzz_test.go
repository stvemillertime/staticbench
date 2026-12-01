package yarax

import "testing"

// FuzzParseDumpJSON: yr dump's JSON. The tool is
// pinned, but the values in it are a sample's (names, strings, numbers
// of any size).
func FuzzParseDumpJSON(f *testing.F) {
	f.Add([]byte(`{"pe":{"is_pe":true,"sections":[{"name":"\u009b2J","raw_data_size":4294967295}],"number_of_sections":1e400}}`))
	f.Add([]byte(`[{"a":[[[[[[[[1]]]]]]]]}]`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseDumpJSON(b)
	})
}
