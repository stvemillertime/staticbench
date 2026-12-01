package splash

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"staticbench/internal/theme"
)

func text(f [][]Seg) []string {
	out := make([]string, len(f))
	for i, l := range f {
		var b strings.Builder
		for _, s := range l {
			b.WriteString(s.Text)
		}
		out[i] = b.String()
	}
	return out
}

// Every frame is W by H, from before the start to past the end.
func TestFrameSize(t *testing.T) {
	for at := -Tick; at <= Length+Tick; at += Tick / 3 {
		f := text(At(at))
		if len(f) != H {
			t.Fatalf("%v: %d lines", at, len(f))
		}
		for i, l := range f {
			if n := utf8.RuneCountInString(l); n != W {
				t.Fatalf("%v: line %d is %d wide: %q", at, i, n, l)
			}
		}
	}
}

// Quick, but not too quick: a few seconds, most of it the hold.
func TestLength(t *testing.T) {
	if Length < 3*time.Second || Length > 5*time.Second {
		t.Errorf("Length %v", Length)
	}
	if hold < Length/2 {
		t.Errorf("the hold is %v of %v", hold, Length)
	}
}

// barRow is the row the bar is drawn on: the one that crosses the screen.
func barRow(t *testing.T, f []string) int {
	t.Helper()
	for i, l := range f {
		if strings.Count(l, "=") > W/3 { // the bench pad has a few, the bar most of a line
			return i
		}
	}
	t.Fatalf("no bar in\n%s", strings.Join(f, "\n"))
	return -1
}

// At least three plates on each side of the bar.
func TestPlates(t *testing.T) {
	f := At(0)
	y := barRow(t, text(f))
	var cols []int
	x := 0
	for _, s := range f[y] {
		for range s.Text {
			if s.Role == rolePlate {
				cols = append(cols, x)
			}
			x++
		}
	}
	left, right := 0, 0
	for _, c := range cols {
		if c < W/2 {
			left++
		} else {
			right++
		}
	}
	if left < 6 || right < 6 { // two cells a plate
		t.Errorf("plates on the bar's row: %d cells left, %d right", left, right)
	}
}

// The bar starts on the hooks, comes off them and out over the chest, is
// held there and goes back onto the hooks.
func TestTimeline(t *testing.T) {
	row := func(at time.Duration) int { return barRow(t, text(At(at))) }
	if r := row(0); r != rackRow {
		t.Errorf("racked at row %d", r)
	}
	if r := row(racked + liftOff/2); r != liftRow {
		t.Errorf("lifted off at row %d", r)
	}
	inHold := racked + liftOff + moveOut + hold/2
	if r := row(inHold); r != holdRow {
		t.Errorf("held at row %d", r)
	}
	if hooks := text(At(inHold))[hookRow]; !strings.Contains(hooks, "||_") || !strings.Contains(hooks, "_||") {
		t.Errorf("the hooks are not empty during the hold: %q", hooks)
	}
	if r := row(Length - relief/2); r != rackRow {
		t.Errorf("racked again at row %d", r)
	}
	if !strings.Contains(strings.Join(text(At(Length)), "\n"), Relieved) {
		t.Error("no relief at the end")
	}
}

// The hold shakes: its frames are not all the same, and the vibration
// marks are drawn; on the hooks the picture is still.
func TestHoldShakes(t *testing.T) {
	start := racked + liftOff + moveOut
	seen := map[string]bool{}
	marks := false
	for at := start; at < start+hold; at += Tick {
		f := At(at)
		seen[strings.Join(text(f), "\n")] = true
		for _, l := range f {
			for _, s := range l {
				if s.Role == roleShake && strings.TrimSpace(s.Text) != "" {
					marks = true
				}
			}
		}
	}
	// The words over the hold: every letter there, in order, a row
	// either way, and not on one row in every frame.
	flat := 0
	for at := start; at < start+hold; at += Tick {
		f := text(At(at))
		var got []rune
		rows := map[int]bool{}
		for x := leftPost + 2; x < W-leftPost-2; x++ { // between the posts, not the plates
			for _, y := range []int{wordsRow, wordsRow + 1} {
				if r := []rune(f[y])[x]; r != ' ' && r != '|' {
					got = append(got, r)
					rows[y] = true
				}
			}
		}
		if string(got) != strings.ReplaceAll(Holding, " ", "") {
			t.Fatalf("%v: the words over the hold are %q", at, string(got))
		}
		if len(rows) == 1 {
			flat++
		}
	}
	if flat > int(hold/Tick)/4 {
		t.Errorf("the words lie flat in %d frames of the hold", flat)
	}
	if strings.Contains(strings.Join(text(At(0)), "\n"), "hoooo") {
		t.Error("the hold's words before the hold")
	}
	if len(seen) < 6 {
		t.Errorf("%d different frames in the hold", len(seen))
	}
	if !marks {
		t.Error("no vibration marks in the hold")
	}
	if a, b := strings.Join(text(At(0)), "\n"), strings.Join(text(At(racked-Tick)), "\n"); a != b {
		t.Error("the racked bar moves")
	}
}

// Every part is drawn in a theme role (no colour of its own), and the
// frames are the same every run.
func TestRolesAndDeterminism(t *testing.T) {
	for at := time.Duration(0); at < Length; at += 170 * time.Millisecond {
		a, b := At(at), At(at)
		if strings.Join(text(a), "") != strings.Join(text(b), "") {
			t.Fatalf("%v: two frames differ", at)
		}
		for _, l := range a {
			for _, s := range l {
				if int(s.Role) >= len(theme.Roles()) {
					t.Fatalf("%v: role %d", at, s.Role)
				}
			}
		}
	}
}
