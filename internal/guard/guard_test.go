package guard

import (
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestCallTurnsPanicIntoError(t *testing.T) {
	err := Call("parse", func() error { panic("bad offset") })
	var pe *PanicError
	if !errors.As(err, &pe) || pe.Name != "parse" || pe.Value != "bad offset" {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(pe.Site, "guard_test.go") {
		t.Errorf("site = %q, want the test's frame", pe.Site)
	}
	if err := Call("ok", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	want := errors.New("plain")
	if err := Call("ok", func() error { return want }); !errors.Is(err, want) {
		t.Fatal(err)
	}
}

func TestCmdTurnsPanicIntoMsg(t *testing.T) {
	if Cmd("x", nil) != nil {
		t.Fatal("nil cmd wrapped")
	}
	msg := Cmd("carve", func() tea.Msg { panic("boom") })()
	pm, ok := msg.(PanicMsg)
	if !ok || pm.Err.Name != "carve" {
		t.Fatalf("msg = %#v", msg)
	}
	if got := Cmd("x", func() tea.Msg { return 7 })(); got != 7 {
		t.Fatalf("msg = %v", got)
	}
}

func TestCmdWrapsBatchAndSequence(t *testing.T) {
	boom := func() tea.Msg { panic("inner") }
	fine := func() tea.Msg { return "fine" }
	for _, outer := range []tea.Cmd{
		func() tea.Msg { return tea.BatchMsg{fine, boom} },
		tea.Sequence(fine, boom),
	} {
		msg := Cmd("outer", outer)()
		var inner []tea.Cmd
		switch m := msg.(type) {
		case tea.BatchMsg:
			inner = m
		default:
			if !isSeq(msg) {
				t.Fatalf("msg = %T", msg)
			}
			inner = seqCmds(msg)
		}
		if len(inner) != 2 || inner[0]() != "fine" {
			t.Fatalf("inner = %v", inner)
		}
		if _, ok := inner[1]().(PanicMsg); !ok {
			t.Fatal("inner panic escaped")
		}
	}
}
