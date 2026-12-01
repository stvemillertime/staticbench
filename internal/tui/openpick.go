package tui

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/buffer"
	"staticbench/internal/recent"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
)

// The Open… picker: "o" (or the toolbar's Open…, the palette)
// lists the open sample tabs, the files opened before and the files of a
// directory. Typing filters all three; a query with a "/" (or starting
// with "~") is a path, and lists that directory with the last part as the
// filter. Enter on a tab switches to it, on a directory lists it, on a
// file opens it in a new tab; Tab completes the selected path. The file
// is mapped read-only, hashed and sniffed in a tea.Cmd, as a pivot sample
// is; the directory is read in a tea.Cmd too.

// RecentFile is a file opened before; RecentStore keeps the list
// (*recent.Store).
type RecentFile = recent.File

// RecentStore reads the recent files and adds to them.
type RecentStore interface {
	Load() ([]RecentFile, error)
	AddAll([]RecentFile) ([]RecentFile, error)
}

// pickDirMax caps the entries read from one directory.
const pickDirMax = 2000

// pickRows caps the visible rows.
const pickRows = 14

type dirEnt struct {
	name string
	dir  bool
	size int64
}

// dirListMsg is a directory's entries (directories first, then by name),
// or why it could not be read. Asked is the directory as the picker
// named it ("" for the working directory); Dir is its absolute path.
type dirListMsg struct {
	Asked string
	Dir   string
	Ents  []dirEnt
	More  int // entries past pickDirMax
	Err   error
}

type pickKind int

const (
	pickHeader pickKind = iota
	pickTab
	pickRecent
	pickDir
	pickFile
	pickQueue // Open folder…: queue the folder listed
)

type pickRow struct {
	kind  pickKind
	tab   int // pickTab: the tab's index
	path  string
	left  string
	right string
}

type openPicker struct {
	// folders is Open folder…: only folders are listed, and
	// the first row queues the folder listed.
	folders bool
	query   string
	home    string // the user's home directory, shown as "~"
	start   string // the directory listed while the query is not a path
	// The listing shown: asked is what was requested, dir its absolute
	// path once it has landed.
	asked   string
	dir     string
	ents    []dirEnt
	more    int
	dirErr  string
	loading bool
	rows    []pickRow
	sel     int // an index into rows; never a header
	top     int
	page    int
	rect    layout.Rect
}

// listDir reads dir (the working directory for "") in a tea.Cmd.
func listDir(asked string) tea.Cmd {
	return func() tea.Msg {
		dir := asked
		if dir == "" {
			wd, err := os.Getwd()
			if err != nil {
				return dirListMsg{Asked: asked, Err: err}
			}
			dir = wd
		}
		dir, err := filepath.Abs(dir)
		if err != nil {
			return dirListMsg{Asked: asked, Err: err}
		}
		es, err := os.ReadDir(dir)
		if err != nil {
			return dirListMsg{Asked: asked, Dir: dir, Err: err}
		}
		m := dirListMsg{Asked: asked, Dir: dir}
		if len(es) > pickDirMax {
			m.More, es = len(es)-pickDirMax, es[:pickDirMax]
		}
		for _, e := range es {
			fi, err := os.Stat(filepath.Join(dir, e.Name())) // follows a link to a directory
			if err != nil || !fi.IsDir() && !fi.Mode().IsRegular() {
				continue
			}
			m.Ents = append(m.Ents, dirEnt{name: e.Name(), dir: fi.IsDir(), size: fi.Size()})
		}
		slices.SortStableFunc(m.Ents, func(x, y dirEnt) int {
			if x.dir != y.dir {
				if x.dir {
					return -1
				}
				return 1
			}
			return cmp.Compare(strings.ToLower(x.name), strings.ToLower(y.name))
		})
		return m
	}
}

func (a *App) cmdOpenPicker(args Args) tea.Cmd {
	if args.Text != "" { // a recent file picked in the jump prompt
		return a.openPath(args.Text)
	}
	a.keys.Reset()
	p := &openPicker{}
	p.home, _ = os.UserHomeDir() // reads $HOME, no I/O
	if a.buf != nil && a.path != "" && filepath.IsAbs(a.path) {
		p.start = filepath.Dir(a.path)
	}
	a.picker = p
	return a.pickerRefresh()
}

// tilde shows a path with the home directory as "~".
func (p *openPicker) tilde(path string) string {
	if p.home != "" && (path == p.home || strings.HasPrefix(path, p.home+string(filepath.Separator))) {
		return "~" + path[len(p.home):]
	}
	return path
}

// expand turns a typed path into a real one ("~" is the home directory).
func (p *openPicker) expand(path string) string {
	if p.home != "" && (path == "~" || strings.HasPrefix(path, "~/")) {
		return p.home + path[1:]
	}
	return path
}

// split parts the query into the directory to list and the filter: a
// query with a separator (or starting with "~") is a path; anything else
// filters the start directory.
func (p *openPicker) split() (dir, filter string, isPath bool) {
	q := p.query
	if !strings.ContainsRune(q, filepath.Separator) && !strings.HasPrefix(q, "~") {
		return p.start, strings.TrimSpace(q), false
	}
	if q == "~" {
		return p.expand("~"), "", true
	}
	i := strings.LastIndexByte(q, filepath.Separator)
	dir = p.expand(q[:i+1])
	return dir, q[i+1:], true
}

// pickerRefresh rebuilds the rows after the query changed, asking for
// the directory when it is not the one listed.
func (a *App) pickerRefresh() tea.Cmd {
	p := a.picker
	dir, _, _ := p.split()
	var cmd tea.Cmd
	if dir != p.asked || !p.loading && p.dir == "" && p.dirErr == "" {
		p.asked, p.loading, p.dirErr = dir, true, ""
		p.dir, p.ents, p.more = "", nil, 0
		cmd = listDir(dir)
	}
	a.pickerRows()
	return cmd
}

func (a *App) applyDirList(m dirListMsg) {
	p := a.picker
	if p == nil || m.Asked != p.asked {
		return // the query moved on
	}
	p.loading, p.dir, p.ents, p.more = false, m.Dir, m.Ents, m.More
	if m.Err != nil {
		p.dirErr = m.Err.Error()
	}
	a.pickerRows()
}

// pickerRows builds the rows: the open tabs, the recent files and the
// directory's entries, each under its header, filtered by the query.
func (a *App) pickerRows() {
	p := a.picker
	_, filter, isPath := p.split()
	p.rows = p.rows[:0]
	section := func(title string, rows []pickRow) {
		if len(rows) > 0 {
			p.rows = append(append(p.rows, pickRow{kind: pickHeader, left: title}), rows...)
		}
	}
	if !isPath && !p.folders {
		var tabs, recents []pickRow
		open := map[string]bool{}
		for i, t := range a.samples {
			if t.buf == nil {
				continue
			}
			open[t.path] = true
			if _, ok := fuzzy(filter, a.tabName(t)); ok {
				tabs = append(tabs, pickRow{kind: pickTab, tab: i, left: fmt.Sprintf("%d  %s", i+1, a.tabName(t))})
			}
		}
		for _, f := range a.recents {
			if open[f.Path] {
				continue
			}
			if _, ok := fuzzy(filter, f.Path); !ok {
				continue
			}
			left := p.tilde(f.Path)
			if len(f.SHA256) >= 8 {
				left = f.SHA256[:4] + "…" + f.SHA256[len(f.SHA256)-4:] + "  " + left
			}
			right := strings.TrimSpace(f.Format + "  " + recentWhen(f.Opened, a.now()))
			recents = append(recents, pickRow{kind: pickRecent, path: f.Path, left: left, right: right})
		}
		section("OPEN TABS", tabs)
		section("RECENT", recents)
	}
	var files []pickRow
	if p.dir != "" {
		if p.folders && filter == "" {
			nf, nd := 0, 0
			for _, e := range p.ents {
				if e.dir {
					nd++
				} else {
					nf++
				}
			}
			right := plural(nf, "file") + " here"
			if nd > 0 {
				right = plural(nf, "file") + " and " + plural(nd, "folder") + " here"
			}
			if p.more > 0 {
				right = fmt.Sprintf("%d+ entries here", pickDirMax)
			}
			files = append(files, pickRow{kind: pickQueue, path: p.dir, left: "queue every file under " + p.tilde(p.dir), right: right})
		}
		if parent := filepath.Dir(p.dir); isPath && filter == "" && parent != p.dir {
			files = append(files, pickRow{kind: pickDir, path: parent, left: "../"})
		}
		for _, e := range p.ents {
			if p.folders && !e.dir {
				continue
			}
			if strings.HasPrefix(e.name, ".") && !strings.HasPrefix(filter, ".") {
				continue
			}
			if _, ok := fuzzy(filter, e.name); !ok {
				continue
			}
			full := filepath.Join(p.dir, e.name)
			if e.dir {
				files = append(files, pickRow{kind: pickDir, path: full, left: e.name + "/"})
			} else {
				files = append(files, pickRow{kind: pickFile, path: full, left: e.name, right: humanSize(e.size)})
			}
		}
		title := "FILES in " + p.tilde(p.dir)
		if p.folders {
			title = "FOLDERS in " + p.tilde(p.dir)
		}
		if p.more > 0 {
			title += fmt.Sprintf(" (first %d; %d more, type to narrow)", pickDirMax, p.more)
		}
		section(title, files)
	}
	p.top = 0
	p.sel = slices.IndexFunc(p.rows, func(r pickRow) bool { return r.kind != pickHeader })
	// With a filter the cursor starts on the best match of any section,
	// not on the first tab. In a typed path the match is against the
	// entry's name, and a name that starts with the filter ranks first
	// (".../fx/x" Enter opened calls.exe, not x.exe).
	if filter != "" {
		best, bestPrefix := -1<<30, false
		for i, r := range p.rows {
			if r.kind == pickHeader {
				continue
			}
			name := r.left
			if isPath {
				name = strings.TrimSuffix(r.left, "/")
			}
			s, _ := fuzzy(filter, name)
			prefix := isPath && strings.HasPrefix(strings.ToLower(name), strings.ToLower(filter))
			if prefix && !bestPrefix || prefix == bestPrefix && s > best {
				best, bestPrefix, p.sel = s, prefix, i
			}
		}
	}
}

// recentWhen says when a file was opened: the time today, "yesterday
// 23:10", or the date.
func recentWhen(t, now time.Time) string {
	if t.IsZero() {
		return ""
	}
	t = t.In(now.Location())
	day := func(x time.Time) time.Time { return time.Date(x.Year(), x.Month(), x.Day(), 0, 0, 0, 0, x.Location()) }
	switch d := day(now).Sub(day(t)); {
	case d <= 0:
		return "today " + t.Format("15:04")
	case d <= 24*time.Hour:
		return "yesterday " + t.Format("15:04")
	case t.Year() == now.Year():
		return t.Format("Jan 2")
	}
	return t.Format("Jan 2 2006")
}

func (p *openPicker) move(d int) {
	n := len(p.rows)
	if n == 0 || p.sel < 0 {
		return
	}
	step := 1
	if d < 0 {
		step = -1
	}
	for range max(d, -d) {
		i := p.sel + step
		for i >= 0 && i < n && p.rows[i].kind == pickHeader {
			i += step
		}
		if i < 0 || i >= n {
			break
		}
		p.sel = i
	}
}

// pickerChoose acts on row i: switch to the tab, list the directory, or
// open the file.
func (a *App) pickerChoose(i int) tea.Cmd {
	p := a.picker
	if i < 0 || i >= len(p.rows) {
		// Nothing listed: a typed path is opened as it stands.
		if q := strings.TrimSpace(p.query); q != "" {
			if _, _, isPath := p.split(); isPath {
				a.picker = nil
				if p.folders {
					return a.startQueue(p.expand(q))
				}
				return a.openPath(p.expand(q))
			}
		}
		return nil
	}
	switch r := p.rows[i]; r.kind {
	case pickTab:
		a.picker = nil
		if r.tab != a.cur {
			before := a.here()
			a.switchTab(r.tab)
			a.tabJump(before)
		}
		a.status = fmt.Sprintf("sample %d/%d %s", a.cur+1, len(a.samples), a.tabName(a.sampleTab))
	case pickDir:
		p.query = p.tilde(r.path)
		if !strings.HasSuffix(p.query, string(filepath.Separator)) {
			p.query += string(filepath.Separator)
		}
		return a.pickerRefresh()
	case pickRecent, pickFile:
		a.picker = nil
		return a.openPath(r.path)
	case pickQueue:
		a.picker = nil
		return a.startQueue(r.path)
	}
	return nil
}

// openPath opens the file at path in a new sample tab: mapped read-only,
// hashed and sniffed in a tea.Cmd, with its case, and added to the
// recent files. A file already open is switched to.
func (a *App) openPath(path string) tea.Cmd {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	name := filepath.Base(path)
	for i, t := range a.samples {
		if t.buf != nil && t.path == path {
			if i != a.cur {
				before := a.here()
				a.switchTab(i)
				a.tabJump(before)
			}
			a.status = fmt.Sprintf("%s is already open in tab %d", name, i+1)
			return nil
		}
	}
	if a.openingPath[path] {
		a.status = "already opening " + name
		return nil
	}
	a.openingPath[path] = true
	store, rec, now := a.cases, a.recent, a.now()
	a.status = "opening " + name + "…"
	return func() tea.Msg {
		m := sampleOpenedMsg{path: path, newTab: true, file: true}
		if fi, err := os.Stat(path); err == nil && fi.IsDir() {
			m.err = fmt.Errorf("it is a directory")
			return m
		}
		m.buf, m.provisional, m.err = buffer.OpenView(path)
		if m.err != nil {
			return m
		}
		f := RecentFile{Path: path, Format: formatName(m.buf.Format), Opened: now}
		if !m.provisional {
			m.kase, m.caseErr = loadCase(store, m.buf.ID)
			f.SHA256 = m.buf.ID.String()
		}
		if rec != nil {
			m.recents, _ = rec.AddAll([]RecentFile{f}) // a list that cannot be written is not worth failing the open
		}
		return m
	}
}

func (a *App) pickerKey(m tea.KeyPressMsg) tea.Cmd {
	p := a.picker
	switch k := m.String(); k {
	case "esc":
		a.picker = nil
	case "enter":
		return a.pickerChoose(p.sel)
	case "up", "ctrl+p", "shift+tab":
		p.move(-1)
	case "down", "ctrl+n":
		p.move(1)
	case "pgdown", "ctrl+d":
		p.move(max(p.page, 1))
	case "pgup":
		p.move(-max(p.page, 1))
	case "tab": // complete the selected path
		if p.sel >= 0 && p.sel < len(p.rows) {
			switch r := p.rows[p.sel]; r.kind {
			case pickDir:
				return a.pickerChoose(p.sel)
			case pickFile, pickRecent:
				p.query = p.tilde(r.path)
				return a.pickerRefresh()
			}
		}
	case "backspace":
		if p.query != "" {
			_, n := utf8.DecodeLastRuneInString(p.query)
			p.query = p.query[:len(p.query)-n]
			return a.pickerRefresh()
		}
	case "ctrl+u":
		p.query = ""
		return a.pickerRefresh()
	case "space":
		p.query += " "
		return a.pickerRefresh()
	default:
		if m.Text != "" && m.Mod&^tea.ModShift == 0 {
			p.query += m.Text
			return a.pickerRefresh()
		}
	}
	return nil
}

// pickerPress chooses the clicked row; a click outside closes the picker.
func (a *App) pickerPress(m tea.Mouse) tea.Cmd {
	p := a.picker
	if !p.rect.Contains(m.X, m.Y) {
		a.picker = nil
		return nil
	}
	if m.Button != tea.MouseLeft {
		return nil
	}
	if row := m.Y - p.rect.Y - 2; row >= 0 && row < p.page {
		if i := p.top + row; i < len(p.rows) && p.rows[i].kind != pickHeader {
			return a.pickerChoose(i)
		}
	}
	return nil
}

// pickerLayer draws the picker near the top, centred, as the palette is.
func (a *App) pickerLayer() *layer {
	p := a.picker
	w := min(100, a.w-4)
	inner := w - 2
	avail := a.h - a.headRows() - a.footRows() - 4
	p.page = min(max(len(p.rows), 1), pickRows, max(avail, 1))
	if p.sel >= 0 {
		if p.sel < p.top {
			p.top = p.sel
		} else if p.sel >= p.top+p.page {
			p.top = p.sel - p.page + 1
		}
		if p.top > 0 && p.rows[p.top].kind != pickHeader && p.rows[p.top-1].kind == pickHeader && p.sel < p.top+p.page-1 {
			p.top-- // keep the section's header in sight
		}
	}
	x, y := (a.w-w)/2, a.headRows()+1
	if y+p.page+3 > a.h {
		y = 0
	}
	p.rect = layout.Rect{X: x, Y: y, W: w, H: p.page + 3}
	tk := a.tk
	bar := tk.Render(theme.BorderFocus, "│")
	pad := func(s string, n int) string { return s + strings.Repeat(" ", max(n-ansi.StringWidth(s), 0)) }

	var b strings.Builder
	if p.folders {
		b.WriteString(a.boxTop(" Open folder ", " Enter on queue… triages the folder · Enter on a folder goes in · Esc closes ", inner))
	} else {
		b.WriteString(a.boxTop(" Open ", " Enter opens · Tab completes · Esc closes ", inner))
	}
	q := "> " + tk.Esc(p.query) + "▏"
	if over := ansi.StringWidth(q) - inner; over > 0 { // a long path keeps its end in sight
		q = "> …" + ansi.TruncateLeft(tk.Esc(p.query), over+1, "") + "▏"
	}
	b.WriteString("\n" + bar + tk.RenderEsc(theme.Text, pad(q, inner)) + bar)
	for r := range p.page {
		i := p.top + r
		line, role := "", theme.Text
		switch {
		case i < len(p.rows) && p.rows[i].kind == pickHeader:
			line, role = " "+p.rows[i].left, theme.Title
		case i < len(p.rows):
			row := p.rows[i]
			lead := "   "
			if i == p.sel {
				lead, role = " ▸ ", theme.Cursor
			}
			rw := ansi.StringWidth(row.right)
			// A file name's hidden characters are shown: x.exe
			// U+202E exe.txt is listed as x.exe\u202eexe.txt.
			left := ansi.Truncate(lead+tk.Esc(row.left), max(inner-rw-3, 1), "…")
			line = pad(left, inner-rw-1) + row.right + " "
		case r == 0:
			role = theme.Dim
			switch {
			case p.loading:
				line = "   reading " + p.tilde(cmp.Or(p.asked, "the working directory")) + "…"
			case p.dirErr != "":
				line = "   " + p.dirErr
			case p.folders:
				line = "   nothing matches (Enter queues the path as typed)"
			default:
				line = "   nothing matches (Enter opens the path as typed)"
			}
		}
		b.WriteString("\n" + bar + tk.RenderEsc(role, pad(ansi.Truncate(line, inner, ""), inner)) + bar)
	}
	foot := ""
	if n := len(p.rows); n > p.page {
		foot = fmt.Sprintf(" ↑/↓ move · %d–%d of %d ", p.top+1, min(p.top+p.page, n), n)
	} else if p.dirErr != "" && len(p.rows) > 0 {
		foot = " " + ansi.Truncate(p.dirErr, max(inner-6, 0), "…") + " "
	}
	b.WriteString("\n" + a.boxBottom(foot, inner))
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(x).Y(y).Z(20).ID("openpicker")
}

// OpenPicker reports whether the Open… picker is showing, with its query,
// its rows as drawn (a header alone on its line) and the selected row.
func (a *App) OpenPicker() (bool, string, []string, int) {
	p := a.picker
	if p == nil {
		return false, "", nil, 0
	}
	out := make([]string, 0, len(p.rows))
	for _, r := range p.rows {
		out = append(out, strings.TrimSpace(r.left+"  "+r.right))
	}
	return true, p.query, out, p.sel
}
