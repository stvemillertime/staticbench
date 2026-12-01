// Command keylat drives the real staticbench binary in a pseudo-terminal
// and measures what the analyst feels: the time from a key's bytes being
// written to the terminal to the end of the frame that answers it, the
// time to the first frame, and the process's resident memory.
//
// It is the R3 keystroke-latency harness. It runs
// the binary with STATICBENCH_HOME set to the scenario's home, which must
// be a throwaway (it refuses the live home, as tools/storeproto does). It
// never reads a sample's bytes itself.
//
//	go run ./tools/keylat -bin ./sb -home /tmp/h -scenario s.json > report.json
//
// -out FILE keeps every byte the binary wrote to the terminal, for the R4
// terminal-escape check.
//
// A scenario is JSON:
//
//	{"args": ["open", "/path/a.exe"], "cols": 160, "rows": 48,
//	 "markers": {"hex": "00000000"},
//	 "phases": [{"name": "hex j", "setup": ["1"], "keys": ["j"], "n": 1000}]}
//
// A key is the bytes a terminal sends ("\u001b[B" is Down). In setup, "@settle"
// waits for the screen to go quiet, "@sleep:N" waits N ms, "@rss" records the
// resident size (the report's rss_peak_kib is the largest seen, sampled
// every 50 ms until the quit), "@vmmap" the mapped-region summary, and "@sig:USR1" or
// "@sig:USR2" signal a binary built with -tags perfprobe to write its
// profiles (cmd/staticbench/perfprobe.go).
//
// The R5 walkthroughs add, with -frames DIR:
// "@shot:NAME" writes the screen to DIR/NAME.svg (colours) and NAME.txt,
// after a resize by one column and back so the binary paints a whole
// frame; "@wait:RE" waits up to 15 s for RE on the screen and notes how
// long it took ("wait_<RE>" in the phase's notes, -1 if never);
// "@size:WxH" resizes the terminal; "@click:RE" and "@rclick:RE" click
// the first text on the screen that matches RE (left or right button).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

type scenario struct {
	Args    []string          `json:"args"`
	Cols    int               `json:"cols"`
	Rows    int               `json:"rows"`
	Markers map[string]string `json:"markers"` // name → regexp on the screen text
	Env     []string          `json:"env"`     // extra KEY=VALUE for the binary
	// SettleMS is the silence that counts as the screen being quiet
	// (default 400), SettleMax how long the start may take (default 120 s).
	SettleMS  int     `json:"settle_ms"`
	SettleMax int     `json:"settle_max_s"`
	Phases    []phase `json:"phases"`
}

type phase struct {
	Name  string   `json:"name"`
	Setup []string `json:"setup"`
	Keys  []string `json:"keys"` // sent in turn, cycled
	N     int      `json:"n"`
	// GapMS ends a frame burst (default 4); QuietMS is the silence waited
	// before the next key (default 30); TimeoutMS is how long a key may go
	// unanswered before it is a miss (default 500).
	GapMS     int `json:"gap_ms"`
	QuietMS   int `json:"quiet_ms"`
	TimeoutMS int `json:"timeout_ms"`
}

type stats struct {
	N, Misses          int
	P50, P95, P99, Max float64 // ms
	Mean               float64
	Min                float64
	Raw                []float64 `json:"raw,omitempty"` // with -raw, in send order
}

type phaseReport struct {
	Name       string            `json:"name"`
	FirstByte  stats             `json:"first_byte"`
	FrameEnd   stats             `json:"frame_end"`
	BytesFrame float64           `json:"bytes_per_frame"`
	RSSKiB     int               `json:"rss_kib"`
	Notes      map[string]string `json:"notes,omitempty"`
}

type report struct {
	Args        []string           `json:"args"`
	FirstByteMS float64            `json:"first_byte_ms"`
	MarkersMS   map[string]float64 `json:"markers_ms"`
	SettledMS   float64            `json:"settled_ms"`
	RSSSettled  int                `json:"rss_settled_kib"`
	// RSSPeak is the largest resident size seen, sampled every 50 ms
	// from the start to the exit (ps, so a peak shorter than that can
	// be missed).
	RSSPeak int           `json:"rss_peak_kib"`
	Phases  []phaseReport `json:"phases"`
	ExitMS  float64       `json:"exit_ms"`
	Screen  string        `json:"screen,omitempty"`
}

// rawOut is -out: where the terminal's bytes are kept. framesDir is
// -frames: where @shot writes.
var rawOut, framesDir string

type chunk struct {
	t time.Time
	b []byte
}

func main() {
	bin := flag.String("bin", "", "the staticbench binary")
	home := flag.String("home", "", "a throwaway STATICBENCH_HOME")
	scen := flag.String("scenario", "", "scenario JSON file")
	screen := flag.Bool("screen", false, "include the last screen's text in the report")
	flag.StringVar(&rawOut, "out", "", "write every byte the binary wrote to the terminal to this file")
	flag.StringVar(&framesDir, "frames", "", "write @shot frames (SVG and text) to this folder")
	flag.Parse()
	if err := run(*bin, *home, *scen, *screen); err != nil {
		fmt.Fprintln(os.Stderr, "keylat:", err)
		os.Exit(1)
	}
}

func refuseLiveHome(home string) error {
	abs, err := filepath.Abs(home)
	if err != nil {
		return err
	}
	for _, live := range []string{os.Getenv("STATICBENCH_HOME"), filepath.Join(os.Getenv("HOME"), ".staticbench")} {
		if live == "" {
			continue
		}
		if l, err := filepath.Abs(live); err == nil && (abs == l || strings.HasPrefix(abs, l+string(filepath.Separator))) {
			return fmt.Errorf("%s is the live home; use a copy", home)
		}
	}
	return nil
}

func run(bin, home, scenPath string, wantScreen bool) error {
	if bin == "" || home == "" || scenPath == "" {
		return errors.New("-bin, -home and -scenario are required")
	}
	if err := refuseLiveHome(home); err != nil {
		return err
	}
	raw, err := os.ReadFile(scenPath)
	if err != nil {
		return err
	}
	var sc scenario
	if err := json.Unmarshal(raw, &sc); err != nil {
		return err
	}
	sc.Cols, sc.Rows = cmpOr(sc.Cols, 160), cmpOr(sc.Rows, 48)
	settle := time.Duration(cmpOr(sc.SettleMS, 400)) * time.Millisecond
	settleMax := time.Duration(cmpOr(sc.SettleMax, 120)) * time.Second

	ctl, term, err := openPTY()
	if err != nil {
		return err
	}
	defer ctl.Close()
	if err := setSize(ctl, sc.Cols, sc.Rows); err != nil {
		return err
	}
	cmd := exec.Command(bin, sc.Args...) //nolint:gosec // the harness runs the binary and arguments it is given
	cmd.Env = append(os.Environ(), "STATICBENCH_HOME="+home, "TERM=xterm-256color", "COLORTERM=truecolor",
		"STATICBENCH_SPLASH=off") // no opening animation to swallow the first key; a scenario's env can set it on
	cmd.Env = append(cmd.Env, sc.Env...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = term, term, term
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = term.Close()
	var peak atomic.Int64
	stopPeak := make(chan struct{})
	peakDone := make(chan struct{})
	go func() {
		defer close(peakDone)
		t := time.NewTicker(50 * time.Millisecond)
		defer t.Stop()
		for {
			if n := int64(rss(cmd.Process.Pid)); n > peak.Load() {
				peak.Store(n)
			}
			select {
			case <-t.C:
			case <-stopPeak:
				return
			}
		}
	}()
	defer func() {
		select {
		case <-stopPeak:
		default:
			close(stopPeak)
		}
	}()
	out := make(chan chunk, 4096)
	var tee *os.File
	if rawOut != "" {
		if tee, err = os.Create(rawOut); err != nil {
			return err
		}
		defer tee.Close() //nolint:errcheck // a report file
	}
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, err := ctl.Read(buf)
			if n > 0 {
				if tee != nil {
					_, _ = tee.Write(buf[:n])
				}
				out <- chunk{time.Now(), bytes.Clone(buf[:n])}
			}
			if err != nil {
				close(out)
				return
			}
		}
	}()
	scr := newScreen(sc.Cols, sc.Rows)
	rep := report{Args: sc.Args, MarkersMS: map[string]float64{}}
	markers := map[string]*regexp.Regexp{}
	for k, v := range sc.Markers {
		markers[k] = regexp.MustCompile(v)
	}
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

	// The start: the first byte, each marker's first appearance, then quiet.
	var last time.Time
	deadline := time.After(settleMax)
	for settled := false; !settled; {
		var timer <-chan time.Time
		if !last.IsZero() {
			timer = time.After(settle - time.Since(last))
		}
		select {
		case c, ok := <-out:
			if !ok {
				return fmt.Errorf("the binary exited during the start: %q", scr.text())
			}
			if rep.FirstByteMS == 0 {
				rep.FirstByteMS = ms(c.t.Sub(start))
			}
			last = c.t
			scr.write(c.b)
			if len(markers) > 0 {
				txt := scr.text()
				for k, re := range markers {
					if _, seen := rep.MarkersMS[k]; !seen && re.MatchString(txt) {
						rep.MarkersMS[k] = ms(c.t.Sub(start))
					}
				}
			}
		case <-timer:
			settled = true
		case <-deadline:
			return fmt.Errorf("not quiet after %s: %q", settleMax, scr.text())
		}
	}
	rep.SettledMS = ms(last.Sub(start))
	rep.RSSSettled = rss(cmd.Process.Pid)

	drainQuiet := func(quiet, max time.Duration) {
		end := time.After(max)
		for {
			select {
			case c, ok := <-out:
				if !ok {
					return
				}
				scr.write(c.b)
			case <-time.After(quiet):
				return
			case <-end:
				return
			}
		}
	}
	var sent time.Time // when the last setup key was written, for @wait
	for _, ph := range sc.Phases {
		pr := phaseReport{Name: ph.Name, Notes: map[string]string{}}
		for si, s := range ph.Setup {
			nextWait := si+1 < len(ph.Setup) && strings.HasPrefix(ph.Setup[si+1], "@wait:")
			switch {
			case s == "@settle":
				drainQuiet(settle, settleMax)
			case strings.HasPrefix(s, "@sleep:"):
				n, _ := strconv.Atoi(strings.TrimPrefix(s, "@sleep:"))
				drainQuiet(time.Duration(n)*time.Millisecond, time.Duration(n)*time.Millisecond)
			case s == "@rss":
				pr.Notes[fmt.Sprintf("rss_%d", len(pr.Notes))] = strconv.Itoa(rss(cmd.Process.Pid))
			case s == "@sig:USR1", s == "@sig:USR2":
				sig := syscall.SIGUSR1
				if s == "@sig:USR2" {
					sig = syscall.SIGUSR2
				}
				_ = cmd.Process.Signal(sig)
				drainQuiet(time.Second, time.Second)
			case s == "@vmmap":
				pr.Notes["vmmap"] = vmmap(cmd.Process.Pid)
			case strings.HasPrefix(s, "@shot:"):
				if framesDir == "" {
					break
				}
				_ = setSize(ctl, sc.Cols-1, sc.Rows)
				drainQuiet(120*time.Millisecond, 2*time.Second)
				scr = newScreen(sc.Cols, sc.Rows)
				_ = setSize(ctl, sc.Cols, sc.Rows)
				drainQuiet(250*time.Millisecond, 5*time.Second)
				name := filepath.Join(framesDir, strings.TrimPrefix(s, "@shot:"))
				if err := os.WriteFile(name+".svg", []byte(scr.svg()), 0o600); err != nil {
					return err
				}
				if err := os.WriteFile(name+".txt", []byte(scr.text()), 0o600); err != nil {
					return err
				}
			case strings.HasPrefix(s, "@wait:"):
				re := regexp.MustCompile(strings.TrimPrefix(s, "@wait:"))
				t0, got := sent, -1.0
				if t0.IsZero() {
					t0 = time.Now()
				}
				end := time.After(15 * time.Second)
			wait:
				for {
					if re.MatchString(scr.text()) {
						got = ms(time.Since(t0))
						break
					}
					select {
					case c, ok := <-out:
						if !ok {
							break wait
						}
						scr.write(c.b)
					case <-end:
						break wait
					}
				}
				pr.Notes["wait_"+re.String()] = strconv.FormatFloat(got, 'f', 1, 64)
			case strings.HasPrefix(s, "@size:"):
				w, h, _ := strings.Cut(strings.TrimPrefix(s, "@size:"), "x")
				sc.Cols, _ = strconv.Atoi(w)
				sc.Rows, _ = strconv.Atoi(h)
				scr = newScreen(sc.Cols, sc.Rows)
				_ = setSize(ctl, sc.Cols, sc.Rows)
				drainQuiet(250*time.Millisecond, 5*time.Second)
			case strings.HasPrefix(s, "@click:"), strings.HasPrefix(s, "@rclick:"):
				btn, pat := 0, strings.TrimPrefix(s, "@click:")
				if strings.HasPrefix(s, "@rclick:") {
					btn, pat = 2, strings.TrimPrefix(s, "@rclick:")
				}
				x, y, ok := scr.find(regexp.MustCompile(pat))
				if !ok {
					pr.Notes["click_miss_"+pat] = "not on screen"
					break
				}
				sent = time.Now()
				seq := fmt.Sprintf("\x1b[<%d;%d;%dM\x1b[<%d;%d;%dm", btn, x+1, y+1, btn, x+1, y+1)
				if _, err := ctl.Write([]byte(seq)); err != nil {
					return err
				}
				drainQuiet(150*time.Millisecond, 5*time.Second)
			default:
				sent = time.Now()
				if _, err := ctl.Write([]byte(s)); err != nil {
					return err
				}
				if !nextWait {
					drainQuiet(150*time.Millisecond, 5*time.Second)
				}
			}
		}
		gap := time.Duration(cmpOr(ph.GapMS, 4)) * time.Millisecond
		quiet := time.Duration(cmpOr(ph.QuietMS, 30)) * time.Millisecond
		timeout := time.Duration(cmpOr(ph.TimeoutMS, 500)) * time.Millisecond
		var fb, fe []float64
		var nbytes, misses int
		for i := range ph.N {
			k := ph.Keys[i%len(ph.Keys)]
			t0 := time.Now()
			if _, err := ctl.Write([]byte(k)); err != nil {
				return err
			}
			var t1, t2 time.Time
			to := time.After(timeout)
		frame:
			for {
				var g <-chan time.Time
				if !t1.IsZero() {
					g = time.After(gap - time.Since(t2))
				}
				select {
				case c, ok := <-out:
					if !ok {
						return errors.New("the binary exited during " + ph.Name)
					}
					if t1.IsZero() {
						t1 = c.t
					}
					t2 = c.t
					nbytes += len(c.b)
					scr.write(c.b)
				case <-g:
					break frame
				case <-to:
					break frame
				}
			}
			if t1.IsZero() {
				misses++
				continue
			}
			fb = append(fb, ms(t1.Sub(t0)))
			fe = append(fe, ms(t2.Sub(t0)))
			// A random wait of up to two frames before the next key, so the
			// keys land at every phase of the renderer's 60 fps ticker
			// rather than locked to it.
			drainQuiet(quiet, 2*time.Second)
			drainQuiet(time.Duration(rand.Int64N(int64(34*time.Millisecond))), time.Second) //nolint:gosec // jitter, not a secret
		}
		pr.FirstByte, pr.FrameEnd = summarize(fb, misses), summarize(fe, misses)
		if len(fe) > 0 {
			pr.BytesFrame = float64(nbytes) / float64(len(fe))
		}
		pr.RSSKiB = rss(cmd.Process.Pid)
		if len(pr.Notes) == 0 {
			pr.Notes = nil
		}
		rep.Phases = append(rep.Phases, pr)
		fmt.Fprintf(os.Stderr, "%-28s frame p50 %6.2f p95 %6.2f p99 %6.2f max %7.2f ms  miss %d  rss %d MiB\n",
			ph.Name, pr.FrameEnd.P50, pr.FrameEnd.P95, pr.FrameEnd.P99, pr.FrameEnd.Max, misses, pr.RSSKiB/1024)
	}
	if wantScreen {
		rep.Screen = scr.text()
	}
	close(stopPeak)
	<-peakDone
	rep.RSSPeak = int(peak.Load())
	t := time.Now()
	_, _ = ctl.Write([]byte{0x11}) // ctrl+q
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	go func() {
		for range out { //nolint:revive // drain until the child closes its side
		}
	}()
	// The exit status is not the measure: a binary that quits is enough.
	var exitErr error
	select {
	case exitErr = <-done:
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		exitErr = <-done
		rep.ExitMS = -1
	}
	if exitErr != nil {
		fmt.Fprintln(os.Stderr, "keylat: the binary exited:", exitErr)
	}
	if rep.ExitMS == 0 {
		rep.ExitMS = ms(time.Since(t))
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

var keepRaw = flag.Bool("raw", false, "keep every sample in the report")

func summarize(v []float64, misses int) stats {
	s := stats{N: len(v), Misses: misses}
	if len(v) == 0 {
		return s
	}
	if *keepRaw {
		s.Raw = slices.Clone(v)
	}
	slices.Sort(v)
	s.Min = v[0]
	at := func(p float64) float64 { return v[min(len(v)-1, int(p*float64(len(v))))] }
	s.P50, s.P95, s.P99, s.Max = at(0.50), at(0.95), at(0.99), v[len(v)-1]
	for _, x := range v {
		s.Mean += x
	}
	s.Mean /= float64(len(v))
	return s
}

// rss is the process's resident size in KiB (ps), 0 if it can't be read.
func rss(pid int) int {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output() //nolint:gosec // a pid
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return n
}

// vmmap is macOS's region summary of the process (empty elsewhere).
func vmmap(pid int) string {
	out, err := exec.Command("vmmap", "-summary", strconv.Itoa(pid)).Output() //nolint:gosec // a pid
	if err != nil {
		return "vmmap: " + err.Error()
	}
	return string(out)
}

func cmpOr(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}
