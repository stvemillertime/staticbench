package guard

import (
	"reflect"

	tea "charm.land/bubbletea/v2"
)

func isSeq(m tea.Msg) bool { return reflect.TypeOf(m) == seqType }

func seqCmds(m tea.Msg) []tea.Cmd {
	return reflect.ValueOf(m).Convert(reflect.TypeOf([]tea.Cmd(nil))).Interface().([]tea.Cmd)
}
