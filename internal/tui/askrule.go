package tui

import (
	"fmt"
	"regexp"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/llm"
	"staticbench/internal/llm/llmstore"
	"staticbench/internal/wizard"
)

// An answer as a YARA-X rule: q Y, the [YARA-X
// rule] button of a thread or of an open kept answer, and the Agent
// page's menu. The rule is a rule in progress with no sample (newRule),
// as a fragment's or a drafted rule's is: it is the analyst's to test.
// The cart is not touched.

// askRuleMsg is a kept answer's subject, found in its sample again for
// the rule (err: it was not, and the rule has the fragments alone).
type askRuleMsg struct {
	tab   *sampleTab
	th    *llmstore.Thread
	sub   llm.Subject
	label string
	err   error
}

// cmdAgentYara makes a rule of the kept answer under the cursor, else of
// the shown thread's.
func (a *App) cmdAgentYara(args Args) tea.Cmd {
	if id, ok := a.cursorKept(args); ok {
		return a.keptRule(id)
	}
	return a.threadRule()
}

// threadRule makes a rule of the shown thread's latest answer.
func (a *App) threadRule() tea.Cmd {
	th := a.curThread()
	if th == nil || th.th.Latest() == nil {
		a.status = "no answer to make a rule of: q Y is for a thread with an answer, or a kept answer (q p shows the Agent page)"
		return nil
	}
	sub := th.sub
	if th.foreign {
		sub = llm.Subject{}
	}
	return a.answerRule(a.sampleTab, th.th, sub, th.label)
}

// keptRule makes a rule of an answer kept in this sample. A thread the
// tab has open knows its subject; another's is found in a job first.
func (a *App) keptRule(id string) tea.Cmd {
	t := a.sampleTab
	for _, th := range t.ask.threads {
		if th.th.ID == id && !th.foreign && th.th.Latest() != nil {
			return a.answerRule(t, th.th, th.sub, th.label)
		}
	}
	kt := a.keptThread(t, id)
	if kt == nil || kt.Latest() == nil {
		return nil
	}
	if t.ev == nil || kt.Kind == llm.SubjectRule { // nothing to look in, or for
		return a.answerRule(t, kt, llm.Subject{}, keptLabel(kt))
	}
	smp := a.askSample(t)
	a.status = "agent: looking for the answer's subject in this sample…"
	return func() tea.Msg {
		m := askRuleMsg{tab: t, th: kt, label: keptLabel(kt)}
		if gerr := askGuard(func() { m.sub, m.err = llmstore.NewFinder(smp).Find(kt) }); gerr != nil {
			m.err = gerr
		}
		if m.err == nil {
			m.label = subjectLabel(m.sub)
		}
		return m
	}
}

func (a *App) applyAskRule(m askRuleMsg) tea.Cmd {
	if !a.hasTab(m.tab) {
		return nil
	}
	if m.err != nil {
		m.sub = llm.Subject{}
	}
	return a.answerRule(m.tab, m.th, m.sub, m.label)
}

// hasTab reports whether t is still one of the app's sample tabs.
func (a *App) hasTab(t *sampleTab) bool {
	for _, x := range a.allTabs() {
		if x == t {
			return true
		}
	}
	return false
}

// answerRule opens the rule: the answer's own drafted rule when it has
// one, else a rule around the subject and the answer's fragments.
func (a *App) answerRule(t *sampleTab, th *llmstore.Thread, sub llm.Subject, label string) tea.Cmd {
	ans := th.Latest()
	if ans == nil {
		return nil
	}
	if len(ans.DraftedRules) > 0 {
		r := ans.DraftedRules[0]
		return a.newRule(ruleStart{name: r.Name, text: r.Text, note: "the agent's drafted rule, a draft: T tests it over the corpora, S saves it, P publishes it", from: "agent"})
	}
	id := a.agentRuleID(t, th, false, answerRuleName)
	text, n := answerRuleText(ans, label, a.subjectSnippet(t, sub), id)
	note := fmt.Sprintf("a new rule from the agent's answer, %s: test it before you trust it", plural(n, "string"))
	if n == 0 {
		note = "a new rule from the agent's answer, with no string yet (its condition is false): the answer is in the comment to work from"
	}
	return a.newRule(ruleStart{name: id.name, text: text, note: note, from: "agent"})
}

// answerRuleName is the name an answer's rule starts with when the
// answer is about no sample open here (agentRuleID).
const answerRuleName = "agent_answer"

// descMax is the longest description the wizard's lint takes (the
// description field's Max in wizard/schema.go).
const descMax = 200

// subjectSnippet is the subject as the cart would write it in a rule: a
// string's definition with its modifiers, or the bytes as a hex pattern.
// "" when the subject has nothing in the sample that can be written.
func (a *App) subjectSnippet(t *sampleTab, sub llm.Subject) string {
	if t == nil || t.buf == nil {
		return ""
	}
	var it evidence.CartItem
	switch sub.Kind {
	case llm.SubjectString:
		if sub.String == nil {
			return ""
		}
		it.Key = sub.Key
	case llm.SubjectFunction:
		fi := sub.Func
		if fi == nil || fi.End <= fi.Start {
			return ""
		}
		it.Span = &evidence.Span{BufferID: t.buf.ID, Offset: fi.Offset, Length: int64(fi.End - fi.Start), Label: "fn " + fi.Label} //nolint:gosec // a function's size
	case llm.SubjectBytes, llm.SubjectBlob:
		sp := sub.Span
		if sp.Length <= 0 || sp.Offset < 0 || sp.Offset+sp.Length > t.buf.Size {
			return ""
		}
		it.Span = &sp
	default:
		return ""
	}
	it.ID = 1
	for _, b := range cart.Build([]evidence.CartItem{it}, a.cartEnv(t)) {
		if b.Var != "" && b.Snippet != "" && b.Pending == "" && b.Problem == "" && b.Section() == cart.SecStrings {
			return b.Snippet
		}
	}
	return ""
}

// fragmentDef matches a rule fragment that is one string definition:
// "$name = …" on one line.
var fragmentDef = regexp.MustCompile(`^\$(\w*)\s*=\s*\S`)

// answerRuleText is a rule around an answer: the summary as its
// description, the subject's own pattern (snippet, "" for none) and every
// fragment that is a string definition under strings:, and the other
// fragments in a comment to work from. It has no import line: the prelude
// has them. n is how many strings it has; with none its condition is
// false. A fragment is the model's text, so the rule may not compile:
// the wizard says where, as for a rule typed by hand. It is named id.name
// and names id's sample in its meta.
func answerRuleText(ans *llm.Answer, about, snippet string, id agentRule) (text string, n int) {
	var defs, rest []string
	used := map[string]bool{}
	name := func(def string) string { // def with a name no earlier string has
		m := fragmentDef.FindStringSubmatch(def)
		if m == nil || m[1] == "" { // anonymous: any number may be
			return def
		}
		id := m[1]
		for k := 2; used[id]; k++ {
			id = fmt.Sprintf("%s_%d", m[1], k)
		}
		used[id] = true
		return "$" + id + def[1+len(m[1]):]
	}
	if snippet = strings.TrimSpace(snippet); snippet != "" {
		defs = append(defs, name(snippet))
	}
	for _, f := range ans.RuleFragments {
		f = strings.TrimSpace(f)
		switch {
		case f == "":
		case fragmentDef.MatchString(f) && !strings.ContainsAny(f, "\n\r"):
			defs = append(defs, name(f))
		default:
			rest = append(rest, f)
		}
	}
	var b strings.Builder
	// The comment's text is quoted or the model's: a "*/" in it would end it.
	safe := func(s string) string { return strings.ReplaceAll(s, "*/", "* /") }
	if len(rest) > 0 {
		b.WriteString("/* the agent suggested, about " + safe(wizard.MetaString(about)) + ":\n")
		for _, f := range rest {
			b.WriteString("   " + strings.ReplaceAll(safe(f), "\n", "\n   ") + "\n")
		}
		b.WriteString("*/\n")
	}
	// The description is the summary's head: the wizard's lint takes at
	// most descMax characters.
	desc := strings.Join(strings.Fields(ans.Summary), " ")
	if r := []rune(desc); len(r) > descMax {
		desc = string(r[:descMax-1]) + "…"
	}
	// Laid out as wizard.BlankRule is.
	b.WriteString("rule " + id.name + "\n{\n    meta:\n")
	b.WriteString("        description = " + wizard.MetaString(desc) + "\n")
	b.WriteString("        source = " + wizard.MetaString("the agent's answer about "+about) + "\n")
	b.WriteString(id.meta("        "))
	if c := strings.TrimSpace(ans.Classification); c != "" {
		b.WriteString("        classification = " + wizard.MetaString(c) + "\n")
	}
	if len(defs) > 0 {
		b.WriteString("    strings:\n")
		for _, d := range defs {
			b.WriteString("        " + d + "\n")
		}
		b.WriteString("    condition:\n        any of them\n}\n")
	} else {
		b.WriteString("    condition:\n        false\n}\n")
	}
	return b.String(), len(defs)
}
