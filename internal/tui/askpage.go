package tui

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/llm"
	"staticbench/internal/llm/llmstore"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	agentview "staticbench/internal/tui/views/agent"
	wizview "staticbench/internal/tui/views/wizard"
)

// The Agent page's cards (ask.go has the asking and the actions). Each
// thing on the page is a card the view folds and filters: the threads,
// the shown thread's own card, one card per turn (the earlier ones start
// folded), the turn waiting for Send, the turn running, and the kept
// answers. The bar down a card's edge says what it is: green answered,
// red failed, amber waiting or running, purple kept. Quoted text, hex,
// offsets and $names in what the agent wrote are coloured, and a rule
// fragment is drawn as YARA-X.

// agentPageState is the page. Ver moves with the tab's threads, the kept
// answers, the agent's pick, the session's cost and the panel's width.
func (a *App) agentPageState(t *sampleTab) agentview.State {
	w := a.cardWidth()
	ver := t.ask.ver*1_000_003 + a.agent.keptVer*1_009 + a.set.ver*7 + uint64(a.agent.turns) + uint64(w)<<48 //nolint:gosec // a change counter
	head, cards := a.askCards(t)
	// Whatever is still wider than the panel goes over more rows: nothing
	// on the page is cut at its edge but a card's title.
	head = foldLines(head, w+2)
	for i := range cards {
		cards[i].Body = foldLines(cards[i].Body, w)
	}
	return agentview.State{Ver: ver, Head: head, Cards: cards}
}

func foldLines(ls []agentview.Line, w int) []agentview.Line {
	out := make([]agentview.Line, 0, len(ls))
	for _, l := range ls {
		out = append(out, foldLine(l, w)...)
	}
	return out
}

// foldLine is l as lines of at most w cells. A line that fits is itself.
// A longer one is cut after a space where it can be, a button is never
// cut, and the later lines start under the first one's text.
func foldLine(l agentview.Line, w int) []agentview.Line {
	total, text := 0, ""
	for _, s := range l.Segs {
		total += ansi.StringWidth(s.Text)
		text += s.Text
	}
	if total <= w || w < 8 {
		return []agentview.Line{l}
	}
	indent := min(len(text)-len(strings.TrimLeft(text, " ")), w/2)
	var out []agentview.Line
	var cur []agentview.Seg
	room, fresh := w, true
	flush := func() {
		out = append(out, agentview.Line{Act: l.Act, What: l.What, Segs: cur})
		cur, room, fresh = []agentview.Seg{seg(strings.Repeat(" ", indent), theme.Text)}, w-indent, true
	}
	for _, s := range l.Segs {
		t := s.Text
		if len(out) > 0 && fresh {
			t = strings.TrimLeft(t, " ") // a later line does not start with the space it was cut at
		}
		for t != "" {
			n := ansi.StringWidth(t)
			if n <= room {
				cur, room, fresh = append(cur, agentview.Seg{Text: t, Role: s.Role, Act: s.Act}), room-n, false
				break
			}
			if s.Act != "" && n <= w-indent && !fresh {
				flush()
				continue
			}
			head := ansi.Truncate(t, room, "")
			if i := strings.LastIndexByte(head, ' '); i > 0 {
				head = head[:i+1]
			} else if !fresh {
				flush()
				continue
			}
			if head == "" { // a cell wider than a whole line: it is drawn cut
				head = t
			}
			cur = append(cur, agentview.Seg{Text: head, Role: s.Role, Act: s.Act})
			t = strings.TrimLeft(t[len(head):], " ")
			flush()
		}
	}
	if !fresh {
		out = append(out, agentview.Line{Act: l.Act, What: l.What, Segs: cur})
	}
	return out
}

// cardWidth is the width the page's text is wrapped to: the center
// panel's, inside its border, the scrollbar and a card's bar.
func (a *App) cardWidth() int {
	if r, ok := a.layout.Rect(PanelCenter); ok && r.W > 0 {
		return max(r.W-5, 40)
	}
	return 100
}

func seg(text string, role theme.Role) agentview.Seg { return agentview.Seg{Text: text, Role: role} }

func btn(text, act string) agentview.Seg {
	return agentview.Seg{Text: "[" + text + "]", Role: theme.Button, Act: act}
}

func gap() agentview.Seg { return agentview.Seg{Text: " "} }

func line(act, what string, segs ...agentview.Seg) agentview.Line {
	return agentview.Line{Act: act, What: what, Segs: segs}
}

func (a *App) askCards(t *sampleTab) ([]agentview.Line, []agentview.Card) {
	head := []agentview.Seg{seg("AGENT", theme.Title)}
	if cfg, ok := a.agentConfig(); ok {
		head = append(head, seg(fmt.Sprintf("  %s · model %s · every tool off", cfg.Kind, cmpOr(cfg.Model, "the CLI's own")), theme.Dim))
	} else {
		head = append(head, seg("  off: Settings → AGENT picks a CLI (g O)", theme.LintWarning))
	}
	if a.agent.turns > 0 {
		head = append(head, seg(fmt.Sprintf(" · session %d turn(s), $%.4f", a.agent.turns, a.agent.cost), theme.Dim))
	}
	lines := []agentview.Line{line("", "", head...),
		line("", "", seg("  space folds a card · / filters · ] q next thread · Q asks about what is under the cursor", theme.Dim))}
	if len(t.ask.threads) == 0 && !t.ask.prep {
		lines = append(lines, line("", "", seg("  nothing asked yet: Q on the bytes, a string, a node, an evidence row or a function asks the agent what it is (q q with a question)", theme.Dim)))
	}
	if t.ask.prep {
		lines = append(lines, line("", "", seg("  reading what to send…", theme.Uncommon)))
	}
	var cards []agentview.Card
	if len(t.ask.threads) > 1 {
		c := agentview.Card{ID: "threads", Title: []agentview.Seg{seg(fmt.Sprintf("THREADS · %d", len(t.ask.threads)), theme.Title)}, Tone: theme.Dim}
		for i, th := range t.ask.threads {
			mark, role := "  ", theme.Text
			if i == t.ask.cur {
				mark, role = "▸ ", theme.TitleFocus
			}
			segs := []agentview.Seg{seg(mark+th.label, role), seg(fmt.Sprintf(" · %d turn(s)", len(th.th.Turns)), theme.Dim)}
			if ans := th.th.Latest(); ans != nil {
				segs = append(segs, seg(" · ", theme.Dim), seg(ans.Classification, theme.SynKeyword))
			}
			if th.kept {
				segs = append(segs, seg(" "+keptGlyph, theme.Unique))
			}
			c.Body = append(c.Body, line("thread:"+strconv.Itoa(i), "thread: "+th.label+" · Enter shows it", segs...))
		}
		cards = append(cards, c)
	}
	// The kept answers come before the shown thread, folded while there is
	// one: under a long thread nobody found them.
	if c, ok := a.keptCard(t, t.curThread() != nil); ok {
		cards = append(cards, c)
	}
	if th := t.curThread(); th != nil {
		cards = append(cards, a.threadCards(t, th)...)
	}
	if c, ok := a.draftsCard(); ok {
		cards = append(cards, c)
	}
	return lines, cards
}

func (t *sampleTab) curThread() *askThread {
	if t.ask.cur < 0 || t.ask.cur >= len(t.ask.threads) {
		return nil
	}
	return t.ask.threads[t.ask.cur]
}

// wrap cuts s into lines of at most w cells: at spaces, and inside a word
// that is longer than a line (a path, a run of hex, base64). The hidden
// characters are escaped first, so a line is as wide as it is drawn
// (prose escapes again, which changes nothing).
func wrap(s string, w int) []string {
	w = max(w, 1)
	var out []string
	for _, para := range strings.Split(termsafe.Text(s), "\n") {
		para = strings.Join(strings.Fields(para), " ")
		if para == "" {
			continue
		}
		for _, l := range strings.Split(ansi.Wrap(para, w, ""), "\n") {
			if l = strings.TrimRight(l, " "); l != "" {
				out = append(out, l)
			}
		}
	}
	return out
}

// packNames is names two spaces apart, on as many lines of at most w
// cells as they need; a name longer than a line is cut over several.
func packNames(names []string, w int) []string {
	var out []string
	cur := ""
	for _, n := range names {
		n = termsafe.Line(n)
		if cur != "" && ansi.StringWidth(cur)+2+ansi.StringWidth(n) > w {
			out, cur = append(out, cur), ""
		}
		if cur != "" {
			cur += "  " + n
			continue
		}
		parts := strings.Split(ansi.Hardwrap(n, w, true), "\n")
		out, cur = append(out, parts[:len(parts)-1]...), parts[len(parts)-1]
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// foldMark starts a row that continues the rule line above it, as the
// wizard's.
const foldMark = "↪ "

// ruleRows is one line of rule text as rows of segments no wider than w
// after lead: the first row starts with lead, the others with its width
// in spaces and foldMark.
func ruleRows(lead agentview.Seg, l string, w int) [][]agentview.Seg {
	n := ansi.StringWidth(lead.Text)
	var out [][]agentview.Seg
	for i, row := range wizview.FoldLine(termsafe.Line(l), max(w-n, 20), max(w-n-2, 18)) {
		segs := []agentview.Seg{lead}
		if i > 0 {
			segs = []agentview.Seg{seg(strings.Repeat(" ", n), theme.Text), seg(foldMark, theme.Dim)}
		}
		for _, sp := range row {
			segs = append(segs, seg(sp.Text, sp.Role))
		}
		out = append(out, segs)
	}
	return out
}

func shortKey(k string) string {
	if i := strings.IndexByte(k, ':'); i >= 0 && len(k) > i+13 {
		return k[:i+13] + "…"
	}
	return k
}

func shortSHA(s string) string {
	if len(s) >= 8 {
		return s[:4] + "…" + s[len(s)-4:]
	}
	return s
}

// threadID names a thread's cards.
func threadID(th *askThread) string { return th.th.ID }

func (a *App) threadCards(t *sampleTab, th *askThread) []agentview.Card {
	w := a.cardWidth()
	id := threadID(th)
	tone := theme.TitleFocus
	title := []agentview.Seg{seg(th.label, theme.TitleFocus), seg("  "+shortKey(th.th.Subject), theme.Dim)}
	if th.kept {
		tone = theme.Unique
		title = append(title, seg("  "+keptGlyph+" kept", theme.Unique))
	}
	own := agentview.Card{ID: id, Title: title, Tone: tone, Sticky: true, What: "the thread: " + th.label}
	if th.th.Latest() != nil {
		keep := "keep"
		if th.kept {
			keep = "kept ✓"
		}
		if th.foreign {
			own.Body = append(own.Body, line("thread:keep", "keep this thread's answer (q k)", btn(keep, "keep")))
			for _, l := range wrap("The kept answer's subject was not found in this sample again ("+th.th.Subject+"): it is here to read. Nothing is asked or made of it.", w) {
				own.Body = append(own.Body, line("", "", seg(l, theme.Dim)))
			}
		} else {
			own.Body = append(own.Body, line("thread:keep", "keep this thread's answer (q k)", btn(keep, "keep"), gap(), btn("follow up…", "followup"), gap(), btn("ask again", "again"), gap(), btn("YARA-X rule", "yara")))
		}
		if acc, rej := th.th.Verdicts(); len(acc)+len(rej) > 0 {
			segs := []agentview.Seg{}
			for _, h := range acc {
				segs = append(segs, seg("accepted "+h.ID+"  ", theme.TestPass))
			}
			for _, h := range rej {
				segs = append(segs, seg("rejected "+h.ID+"  ", theme.LintError))
			}
			own.Body = append(own.Body, line("", "", segs...))
		}
	}
	cards := []agentview.Card{own}
	n := len(th.th.Turns)
	for i, tn := range th.th.Turns {
		cards = append(cards, a.turnCard(t, th, i, tn, i == n-1, w))
	}
	if p := th.pending; p != nil {
		cfg, _ := a.agentConfig()
		c := agentview.Card{ID: id + "/pending", Tone: theme.Uncommon,
			Title: []agentview.Seg{seg("READY TO SEND", theme.Uncommon), seg("  nothing has gone out yet", theme.Dim)}}
		c.Body = []agentview.Line{
			line("", "", seg(cfg.Kind, theme.Tag), seg(" · model "+cmpOr(cfg.Model, "the CLI's own")+" · to the CLI's remote model", theme.Text)),
			line("", "", seg("sample ", theme.Dim), seg(t.buf.ID.String(), theme.SynNumber)),
			line("", "", seg(th.label, theme.Text), seg(" · ", theme.Dim), seg(strconv.Itoa(p.bytes), theme.SynNumber), seg(" sample bytes in the packet", theme.Text)),
			line("", "", seg("sample content goes only inside fenced data blocks · ui.toml llm_confirm: "+cmpOr(a.set.ui.LLMConfirm, "first"), theme.Dim)),
			line("send", "send this turn to the agent (q s)", btn("send", "send"), gap(), btn("cancel", "cancel")),
		}
		cards = append(cards, c)
	}
	if r := t.ask.run; r != nil && r.thread == th {
		c := agentview.Card{ID: id + "/run", Tone: theme.Uncommon,
			Title: []agentview.Seg{seg("RUNNING", theme.Uncommon), seg(fmt.Sprintf("  %s · %s", r.turn.q.Kind(), a.now().Sub(r.started).Round(time.Second)), theme.Dim)}}
		ls := wrap(r.text.String(), w)
		if len(ls) > 8 {
			ls = ls[len(ls)-8:]
		}
		for _, l := range ls {
			c.Body = append(c.Body, line("", "", seg(l, theme.Dim)))
		}
		c.Body = append(c.Body, line("stop", "stop the turn (q x)", btn("stop", "stop")))
		cards = append(cards, c)
	}
	return cards
}

func statusRole(r *llm.Result) theme.Role {
	switch {
	case r == nil:
		return theme.Dim
	case r.Status == llm.StatusAnswered:
		return theme.TestPass
	case r.Status == llm.StatusDeclined || r.Status == llm.StatusOverBudget:
		return theme.LintWarning
	}
	return theme.LintError
}

func confRole(c int) theme.Role {
	switch {
	case c >= 70:
		return theme.TestPass
	case c >= 40:
		return theme.Uncommon
	}
	return theme.Dim
}

func (a *App) turnCard(t *sampleTab, th *askThread, i int, tn llmstore.Turn, last bool, w int) agentview.Card {
	words := turnWords(th.th, tn)
	r := tn.Result
	c := agentview.Card{ID: fmt.Sprintf("%s/turn%d", threadID(th), i), Tone: statusRole(r), Folded: !last}
	c.Title = []agentview.Seg{seg(fmt.Sprintf("TURN %d", i+1), theme.Title), seg(" · "+tn.Kind+" · ", theme.Dim), seg(clipCell(words, 70), theme.Text)}
	if n := len([]rune(words)); n > 70 || len(fmt.Sprintf("TURN %d · %s · ", i+1, tn.Kind))+n+3 > w { // the title cuts it: the whole question, in the card
		for k, l := range wrap(words, max(w-7, 20)) {
			p := "asked  "
			if k > 0 {
				p = "       "
			}
			c.Body = append(c.Body, line("", "", append([]agentview.Seg{seg(p, theme.Dim)}, prose(l, theme.Text)...)...))
		}
	}
	if r == nil {
		return c
	}
	if ans := r.Answer; ans != nil && !last {
		c.Title = append(c.Title, seg("  "+ans.Classification, theme.SynKeyword)) // folded, the title says what it found
	}
	meta := []agentview.Seg{seg(string(r.Status), statusRole(r)), seg(" · ", theme.Dim), seg(r.Provider+" "+r.Model, theme.Dim),
		seg(fmt.Sprintf(" · %d in / %d out · ", r.Usage.InputTokens, r.Usage.OutputTokens), theme.Dim), seg(fmt.Sprintf("$%.4f", r.CostUSD), theme.SynNumber)}
	if r.Replay {
		meta = append(meta, seg(" · ", theme.Dim), seg("replay", theme.Unique))
		if r.Sample != "" && r.Sample != t.buf.ID.String() {
			meta = append(meta, seg(" (answered for sample "+shortSHA(r.Sample)+")", theme.Dim))
		}
	}
	c.Body = append(c.Body, line("", "", meta...))
	for _, l := range wrap(r.Error, w) {
		c.Body = append(c.Body, line("", "", seg(l, theme.LintError)))
	}
	ans := r.Answer
	if ans == nil {
		return c
	}
	for j, l := range wrap(ans.Summary, max(w-len(ans.Classification)-2, 20)) {
		if j == 0 {
			c.Body = append(c.Body, line("", "", append([]agentview.Seg{seg(ans.Classification, theme.SynKeyword), seg("  ", theme.Text)}, prose(l, theme.Text)...)...))
			continue
		}
		c.Body = append(c.Body, line("", "", append([]agentview.Seg{seg(strings.Repeat(" ", len(ans.Classification)+2), theme.Text)}, prose(l, theme.Text)...)...))
	}
	if !last {
		return c
	}
	acc, rej := th.th.Verdicts()
	ruled := map[string]string{}
	for _, h := range acc {
		ruled[h.ID] = "accepted"
	}
	for _, h := range rej {
		ruled[h.ID] = "rejected"
	}
	for j, h := range ans.Hypotheses {
		act := "hyp:" + strconv.Itoa(j)
		what := "hypothesis " + h.ID + ": " + clipCell(h.Claim, 60)
		lead := fmt.Sprintf("%s %3d%%  ", h.ID, h.Confidence)
		claimRole := theme.Text
		var tail []agentview.Seg
		switch ruled[h.ID] {
		case "accepted":
			tail = []agentview.Seg{seg(" · accepted", theme.TestPass)}
		case "rejected":
			claimRole = theme.Dim
			tail = []agentview.Seg{seg(" · rejected", theme.LintError)}
		}
		c.Body = append(c.Body, line("", "", seg("", theme.Text))) // a gap above each hypothesis
		for k, l := range wrap(h.Claim, max(w-len(lead), 20)) {
			var segs []agentview.Seg
			if k == 0 {
				segs = []agentview.Seg{seg(h.ID, theme.Title), seg(" ", theme.Text), seg(fmt.Sprintf("%3d%%", h.Confidence), confRole(h.Confidence)), seg("  ", theme.Text)}
			} else {
				segs = []agentview.Seg{seg(strings.Repeat(" ", len(lead)), theme.Text)}
			}
			segs = append(segs, prose(l, claimRole)...)
			c.Body = append(c.Body, line(act, what, segs...))
		}
		if len(tail) > 0 {
			c.Body[len(c.Body)-1].Segs = append(c.Body[len(c.Body)-1].Segs, tail...)
		}
		for _, sp := range h.Spans {
			where := "another buffer"
			if sp.Buffer == t.buf.ID.String() {
				where = "this sample"
			}
			c.Body = append(c.Body, line(act, what, seg(strings.Repeat(" ", len(lead)), theme.Text), seg("span ", theme.Dim),
				seg(fmt.Sprintf("%#x", sp.Offset), theme.SynNumber), seg("+", theme.Dim), seg(strconv.FormatInt(sp.Length, 10), theme.SynNumber), seg(" in "+where, theme.Dim)))
		}
		// The buttons, on as many lines as the panel needs.
		bw := "hypothesis " + h.ID + ": c carts it, q c challenges it"
		ind := strings.Repeat(" ", len(lead))
		segs := []agentview.Seg{seg(ind, theme.Text)}
		used := len(ind)
		for _, b := range []string{"cart", "challenge", "reject", "accept"} {
			n := len(b) + 3
			if used+n > w && len(segs) > 1 {
				c.Body = append(c.Body, line(act, bw, segs...))
				segs, used = []agentview.Seg{seg(ind, theme.Text)}, len(ind)
			}
			segs = append(segs, btn(b, act+":"+b), gap())
			used += n
		}
		c.Body = append(c.Body, line(act, bw, segs...))
	}
	if len(ans.RuleFragments) > 0 || len(ans.ProposedRecipes) > 0 {
		c.Body = append(c.Body, line("", "", seg("", theme.Text)))
	}
	for j, f := range ans.RuleFragments {
		act := "frag:" + strconv.Itoa(j)
		what := "a rule fragment: q w makes a new rule of it"
		rows := ruleRows(seg("rule fragment  ", theme.Dim), f, w-12) // room for [new rule] after a short one
		for k, segs := range rows {
			if k == len(rows)-1 {
				segs = append(segs, seg("  ", theme.Text), btn("new rule", act))
			}
			c.Body = append(c.Body, line(act, what, segs...))
		}
	}
	for j, rc := range ans.ProposedRecipes {
		act := "recipe:" + strconv.Itoa(j)
		c.Body = append(c.Body, line(act, "a proposed recipe: q w opens it in the recipe editor, unapplied", seg("recipe  ", theme.Dim),
			seg(fmt.Sprintf("%#x", rc.Offset), theme.SynNumber), seg("+", theme.Dim), seg(strconv.FormatInt(rc.Length, 10), theme.SynNumber),
			seg(" | ", theme.Dim), seg(rc.Steps, theme.SynKeyword), seg("  ", theme.Text), btn("recipe editor", act)))
		for _, l := range wrap(rc.Why, max(w-8, 20)) {
			c.Body = append(c.Body, line(act, "", append([]agentview.Seg{seg("        ", theme.Text)}, prose(l, theme.Dim)...)...))
		}
		c.Body = append(c.Body, a.checkLines(act, r, fmt.Sprintf("recipe %d", j+1), w)...)
	}
	c.Body = append(c.Body, a.draftLines(r, w)...)
	if len(ans.NextSteps) > 0 {
		c.Body = append(c.Body, line("", "", seg("", theme.Text)))
	}
	for _, s := range ans.NextSteps {
		for k, l := range wrap(s, w-6) {
			p := "next  "
			if k > 0 {
				p = "      "
			}
			c.Body = append(c.Body, line("", "", append([]agentview.Seg{seg(p, theme.Uncommon)}, prose(l, theme.Text)...)...))
		}
	}
	return c
}

// keptSummaryLines is how many lines of a kept answer's summary its open
// row shows; the thread has the rest.
const keptSummaryLines = 6

// keptLabel names a kept thread's subject: the words it was kept with,
// else its kind and its place in the sample, else the head of its key.
func keptLabel(t *llmstore.Thread) string {
	if t.Label != "" {
		return t.Label
	}
	if p := keptPlace(t); p != "" {
		return string(t.Kind) + " " + p
	}
	if strings.HasPrefix(t.Subject, string(t.Kind)+":") { // "string:26c1…" says its kind
		return shortKey(t.Subject)
	}
	return string(t.Kind) + " " + shortKey(t.Subject)
}

// keptPlace is where a kept thread's subject is in its sample, "" when
// the thread does not say.
func keptPlace(t *llmstore.Thread) string {
	switch w := t.Where; {
	case w.VA != 0:
		return fmt.Sprintf("va %#x", w.VA)
	case w.Length > 0:
		return fmt.Sprintf("%#x+%d", w.Offset, w.Length)
	}
	return ""
}

// turnWords is what the analyst asked in a turn, in words.
func turnWords(th *llmstore.Thread, tn llmstore.Turn) string {
	switch {
	case tn.Hyp != nil:
		return fmt.Sprintf("challenge %s: %s", tn.Hyp.ID, tn.Words)
	case strings.TrimSpace(tn.Words) != "":
		return tn.Words
	case th.Help != "" && tn.Kind == llm.TurnAsk:
		return helpWords[th.Help]
	}
	return "what is this?"
}

// keptQuestion is the question a kept thread began with.
func keptQuestion(t *llmstore.Thread) string {
	if len(t.Turns) == 0 {
		return "what is this?"
	}
	return turnWords(t, t.Turns[0])
}

// keptCard lists the answers kept in the tab's sample, the newest first,
// a line each: the question, what it was about, the classification and
// the day. One of them is open at a time (askState.keptOpen): the whole
// question, the head of the summary and its buttons. The card starts
// folded when a thread is shown (folded).
func (a *App) keptCard(t *sampleTab, folded bool) (agentview.Card, bool) {
	list := a.keptOf(t)
	if len(list) == 0 {
		return agentview.Card{}, false
	}
	w := a.cardWidth()
	c := agentview.Card{ID: "kept", Tone: theme.Unique, Folded: folded,
		Title: []agentview.Seg{seg(fmt.Sprintf("KEPT ANSWERS · %d", len(list)), theme.Unique), seg("  "+keptGlyph+" kept in this sample · Enter shows one", theme.Dim)}}
	for _, kt := range list {
		open := t.ask.keptOpen == kt.ID
		act := "kept:" + kt.ID
		what := "a kept answer: Enter shows it here (one at a time), q Y makes a YARA-X rule of it, q k stops keeping it"
		mark := "▸ "
		if open {
			mark = "▾ "
		}
		q, label, day := keptQuestion(kt), clipCell(keptLabel(kt), 34), kt.Updated.Local().Format("2006-01-02")
		class := ""
		ans := kt.Latest()
		if ans != nil {
			class = clipCell(ans.Classification, 24)
		}
		// The row is one line: the question takes the room the rest
		// leaves, and a narrow card drops the day, then cuts the label.
		room := func() int {
			n := w - len([]rune(mark+keptGlyph+" ")) - 3 - len([]rune(label))
			if class != "" {
				n -= 3 + len([]rune(class))
			}
			if day != "" {
				n -= 3 + len(day)
			}
			return n
		}
		const minQ = 16
		if room() < minQ {
			day = ""
		}
		if r := room(); r < minQ {
			label = clipCell(label, max(len([]rune(label))-(minQ-r), 8))
		}
		segs := []agentview.Seg{seg(mark, theme.Link), seg(keptGlyph+" ", theme.Unique), seg(clipCell(strings.Join(strings.Fields(q), " "), max(room(), 8)), theme.Text),
			seg(" · ", theme.Dim), seg(label, theme.Tag)}
		if class != "" {
			segs = append(segs, seg(" · ", theme.Dim), seg(class, theme.SynKeyword))
		}
		if day != "" {
			segs = append(segs, seg(" · "+day, theme.Dim))
		}
		c.Body = append(c.Body, line(act, what, segs...))
		if !open {
			continue
		}
		for k, l := range wrap(q, max(w-9, 20)) {
			p := "  asked  "
			if k > 0 {
				p = "         "
			}
			c.Body = append(c.Body, line(act, what, seg(p, theme.Dim), seg(l, theme.Text)))
		}
		about := []agentview.Seg{seg("  about  ", theme.Dim), seg(clipCell(keptLabel(kt), max(w-40, 20)), theme.Tag)}
		if !strings.HasPrefix(keptLabel(kt), string(kt.Kind)) { // the label of a string or a function says its kind
			about = append(about, seg(" · "+string(kt.Kind), theme.Dim))
		}
		if p := keptPlace(kt); p != "" && !strings.Contains(keptLabel(kt), p) {
			about = append(about, seg(" · ", theme.Dim), seg(p, theme.SynNumber))
		}
		about = append(about, seg(" · kept "+kt.Updated.Local().Format("2006-01-02"), theme.Dim)) // a narrow row drops its day
		c.Body = append(c.Body, line(act, what, about...))
		if ans != nil {
			ls := wrap(ans.Summary, max(w-2, 20))
			more := len(ls) - keptSummaryLines
			if more > 0 {
				ls = ls[:keptSummaryLines]
			}
			for _, l := range ls {
				c.Body = append(c.Body, line(act, what, append([]agentview.Seg{seg("  ", theme.Text)}, prose(l, theme.Text)...)...))
			}
			if more > 0 {
				c.Body = append(c.Body, line(act, what, seg(fmt.Sprintf("  … %d more lines: the thread has them all", more), theme.Dim)))
			}
		}
		c.Body = append(c.Body, line(act+":open", "the open kept answer: Enter shows its whole thread",
			seg("  ", theme.Text), btn("open thread", act+":open"), gap(), btn("YARA-X rule", act+":rule"), gap(), btn("stop keeping", act+":drop")))
	}
	return c, true
}

// prose colours what the agent wrote: quoted text as a string, `code` and
// $names as a variable, 0x… numbers and runs of hex bytes as numbers; the
// rest in base.
func prose(s string, base theme.Role) []agentview.Seg {
	var out []agentview.Seg
	s = termsafe.Text(s) // the model may echo the sample's text: its hidden characters shown
	put := func(t string, r theme.Role) {
		if t == "" {
			return
		}
		if n := len(out); n > 0 && out[n-1].Role == r {
			out[n-1].Text += t
			return
		}
		out = append(out, seg(t, r))
	}
	rs := []rune(s)
	for i := 0; i < len(rs); {
		c := rs[i]
		switch {
		case c == '"' || c == '`' || c == '\'' && (i == 0 || !unicode.IsLetter(rs[i-1])):
			j := i + 1
			for j < len(rs) && rs[j] != c {
				if rs[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(rs) {
				put(string(rs[i:]), base)
				return out
			}
			role := theme.String
			if c == '`' {
				role = theme.SynVariable
			}
			put(string(rs[i:j+1]), role)
			i = j + 1
		case c == '$' && i+1 < len(rs) && (unicode.IsLetter(rs[i+1]) || rs[i+1] == '_'):
			j := i + 1
			for j < len(rs) && (unicode.IsLetter(rs[j]) || unicode.IsDigit(rs[j]) || rs[j] == '_') {
				j++
			}
			put(string(rs[i:j]), theme.SynVariable)
			i = j
		case c == '0' && i+1 < len(rs) && (rs[i+1] == 'x' || rs[i+1] == 'X') && (i == 0 || !proseWord(rs[i-1])):
			j := i + 2
			for j < len(rs) && isHex(rs[j]) {
				j++
			}
			put(string(rs[i:j]), theme.SynNumber)
			i = j
		case isHex(c) && (i == 0 || !proseWord(rs[i-1])):
			// A run of two or more hex bytes ("4D 5A 90").
			j, n := i, 0
			for j+1 < len(rs) && isHex(rs[j]) && isHex(rs[j+1]) && (j+2 == len(rs) || !proseWord(rs[j+2])) {
				n++
				j += 2
				if j < len(rs) && rs[j] == ' ' && j+2 < len(rs) && isHex(rs[j+1]) && isHex(rs[j+2]) {
					j++
					continue
				}
				break
			}
			if run := string(rs[i:j]); n >= 2 && (strings.ContainsAny(run, "0123456789") || run == strings.ToUpper(run)) {
				put(run, theme.SynNumber)
				i = j
				continue
			}
			put(string(c), base)
			i++
		default:
			put(string(c), base)
			i++
		}
	}
	return out
}

func isHex(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F'
}

func proseWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }

// checkLines are what staticbench found when it checked one drafted
// thing (assist.Verifier): ✓ or ✗ and each line.
func (a *App) checkLines(act string, r *llm.Result, what string, w int) []agentview.Line {
	var out []agentview.Line
	home := a.set.opts.Home.Home
	for _, c := range r.Checks {
		if c.What != what {
			continue
		}
		mark, role := "✓ checked", theme.TestPass
		if !c.OK {
			mark, role = "✗ checked", theme.LintError
		}
		for k, l := range c.Lines {
			lead := seg("          ", theme.Text)
			if k == 0 {
				lead = seg("  "+mark+" ", role)
			}
			if home != "" { // the home's folders by their place in it
				l = strings.ReplaceAll(l, home+string(filepath.Separator), homeMark+"/")
			}
			for n, part := range wrap(l, max(w-12, 20)) {
				if n > 0 {
					lead = seg("          ", theme.Text)
				}
				out = append(out, line(act, "what staticbench found when it checked "+what, lead, seg(part, theme.Dim)))
			}
		}
	}
	return out
}

// homeMark stands for the staticbench home in what a check says.
const homeMark = "<home>"

// maxRuleLines is how much of a drafted rule a card shows.
const maxRuleLines = 40

// draftLines are a help answer's drafted rules and plugin draft, with
// what staticbench found when it checked them.
func (a *App) draftLines(r *llm.Result, w int) []agentview.Line {
	ans := r.Answer
	var out []agentview.Line
	if len(ans.DraftedRules)+len(ans.DraftedPlugins) > 0 {
		out = append(out, line("", "", seg("", theme.Text)))
	}
	for j, d := range ans.DraftedRules {
		act := "draft:" + strconv.Itoa(j)
		what := "a drafted rule: q w opens it as a new draft rule tab"
		out = append(out, line(act, what, seg("drafted rule  ", theme.Dim), seg(d.Name, theme.SynKeyword), seg("  ", theme.Text), btn("open as draft", act)))
		ls := strings.Split(strings.TrimRight(d.Text, "\n"), "\n")
		for k, l := range ls {
			if k == maxRuleLines {
				out = append(out, line(act, what, seg(fmt.Sprintf("    … %d more lines ([open as draft] shows them)", len(ls)-maxRuleLines), theme.Dim)))
				break
			}
			for _, segs := range ruleRows(seg("    ", theme.Text), l, w) {
				out = append(out, line(act, what, segs...))
			}
		}
		if d.Why != "" {
			for _, l := range wrap(d.Why, max(w-4, 20)) {
				out = append(out, line(act, what, append([]agentview.Seg{seg("    ", theme.Text)}, prose(l, theme.Dim)...)...))
			}
		}
		out = append(out, a.checkLines(act, r, "rule "+d.Name, w)...)
	}
	for _, p := range ans.DraftedPlugins {
		act := "install:" + p.Name
		what := "a plugin draft under plugins/_drafts, " + draftWarning + ": q i installs it, off"
		out = append(out, line(act, what, seg("plugin draft  ", theme.Dim), seg(p.Name, theme.SynKeyword), seg(fmt.Sprintf("  %s · %d files  ", p.Kind, len(p.Files)), theme.Dim), btn("install draft", act)))
		names := make([]string, len(p.Files))
		for k, f := range p.Files {
			names[k] = f.Path
		}
		for _, l := range packNames(names, max(w-4, 20)) {
			out = append(out, line(act, what, seg("    ", theme.Text), seg(l, theme.String)))
		}
		for _, l := range wrap(p.Why, max(w-4, 20)) {
			out = append(out, line(act, what, append([]agentview.Seg{seg("    ", theme.Text)}, prose(l, theme.Dim)...)...))
		}
		out = append(out, a.checkLines(act, r, "plugin "+p.Name, w)...)
	}
	return out
}

// draftsCard lists plugins/_drafts: what the agent drafted and was not
// installed yet.
func (a *App) draftsCard() (agentview.Card, bool) {
	list := a.agent.drafts
	if len(list) == 0 {
		return agentview.Card{}, false
	}
	c := agentview.Card{ID: "drafts", Tone: theme.Uncommon, Folded: true,
		Title: []agentview.Seg{seg(fmt.Sprintf("PLUGIN DRAFTS · %d", len(list)), theme.Uncommon), seg("  plugins/_drafts: not installed, never built or started by staticbench", theme.Dim)}}
	for _, d := range list {
		act := "install:" + d.Name
		segs := []agentview.Seg{seg(d.Name, theme.SynKeyword), seg(fmt.Sprintf("  %s · %d files  ", cmpOr(d.Kind, "?"), d.Files), theme.Dim)}
		if d.Err != nil {
			segs = append(segs, seg(clipCell(d.Err.Error(), 60), theme.LintError))
		} else {
			segs = append(segs, btn("install draft", act))
		}
		c.Body = append(c.Body, line(act, "plugin draft "+d.Name+", "+draftWarning+": q i installs it into plugins/, off", segs...))
	}
	return c, true
}
