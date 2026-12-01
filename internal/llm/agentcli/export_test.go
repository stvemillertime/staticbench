package agentcli

import "strings"

// Unfence is unfence, for the tests.
func Unfence(s string) string { return unfence(s) }

// ReadAntigravity reads stream (agy's stream-json lines) and gives the
// error the run ends in, nil when it ends in an answer.
func ReadAntigravity(stream string) error {
	r := &antigravityReader{}
	for l := range strings.SplitSeq(stream, "\n") {
		if err := r.line([]byte(l)); err != nil {
			return err
		}
	}
	_, _, err := r.result()
	return err
}
