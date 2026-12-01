package structure

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"staticbench/internal/session"
)

// The facts only the engines know. The tree is the
// native parse's, built in a job before any engine has run, and a PE's
// version info, its Authenticode signatures, the Rich header's tools,
// the PDB path, its delay imports, a Mach-O's entitlements and code
// signing certificates come from YARA-X's modules alone; the similarity
// hashes (authentihash, section sha256 and TLSH, icon dHash, telfhash,
// the Go build ID, the .NET MVID and typelib, ssdeep) from the features
// adapter. They were only rows of FEATURES. Facts makes branches of them
// from the session's feature evidence, and the view puts them under the
// format's row as the evidence lands (syncFacts): each row is the
// feature's evidence (its key, so Enter, the Inspector and a pivot work,
// and its span when it has one).

// The branches' labels. Each has a glossary entry.
const (
	FactVersionInfo  = "version info"
	FactSignatures   = "signatures"
	FactRich         = "rich header"
	FactPDB          = "PDB path"
	FactDelayImports = "delay imports"
	FactEntitlements = "entitlements"
	FactCertificates = "certificates"
	FactHashes       = "hashes"
)

// factGroup is one branch: the features at path or under path + ".".
type factGroup struct {
	label, path string
	kv          bool // a map: each value is "Name=value" (pe.version_info)
	list        bool // a list of strings: each value is its row's label
}

// factGroups in the order they are drawn, before the hashes.
var factGroups = []factGroup{
	{label: FactVersionInfo, path: "pe.version_info", kv: true},
	{label: FactSignatures, path: "pe.signatures"},
	{label: FactRich, path: "pe.rich_signature"},
	{label: FactPDB, path: "pe.pdb_path", list: true}, // a branch: a path's cell would widen the root's columns
	{label: FactDelayImports, path: "pe.delayed_import_details"},
	{label: FactEntitlements, path: "macho.entitlements", list: true},
	{label: FactCertificates, path: "macho.certificates"},
}

// hashLabels names the similarity hashes by the end of their path (an
// sb.<format>. path, or the YARA-X path one mirrors), in the order the
// hashes branch lists them; a section's are by section after them.
var hashLabels = []struct{ suffix, label string }{
	{"imphash", "imphash"},
	{"authentihash", "authentihash"},
	{"rich.hash", "rich hash"},
	{"icon.dhash", "icon dhash"},
	{"telfhash", "telfhash"},
	{"go.build_id", "Go build ID"},
	{"mvid", ".NET MVID"},
	{"typelib", ".NET typelib"},
	{"file.ssdeep", "ssdeep"},
	{"sections.md5", "md5"},
	{"sections.sha256", "sha256"},
	{"sections.tlsh", "tlsh"},
}

// leafOrder ranks a branch's rows by their field: who, then when, then
// the rest as they came.
var leafOrder = []string{"subject", "issuer", "serial", "not_before", "not_after", "sign_time", "thumbprint", "verified",
	"library_name", "key", "toolid", "version", "times"}

// Facts makes the branches of the engines' facts from feature evidence,
// in the order the branches are drawn; nil when there is none.
func Facts(ents []*session.Entry) []*Node {
	var out []*Node
	for _, g := range factGroups {
		if n := g.build(ents); n != nil {
			out = append(out, n)
		}
	}
	if n := hashes(ents); n != nil {
		out = append(out, n)
	}
	return out
}

// paths are an entry's feature paths: its own, and the sb.* one it
// mirrors.
func paths(e *session.Entry) (path, sb string) {
	path = e.Meta["path"]
	if path == "" {
		path, _, _ = strings.Cut(strings.TrimPrefix(e.Key, "feature:"), "=")
	}
	return path, e.Meta["sb"]
}

// leaf is a fact's row: its field's label and its value in the cell.
func leaf(e *session.Entry, label string) *Node {
	val := e.Value
	if at, ok := e.TimeText(); ok { // a time in full (the key has only the month)
		val = at
	}
	n := &Node{Label: label, Cells: []string{val}, Key: e.Key}
	if len(e.Spans) > 0 {
		n.Off, n.Len = e.Spans[0].Offset, e.Spans[0].Length
	}
	return n
}

func (g factGroup) build(ents []*session.Entry) *Node {
	root := &Node{Label: g.label}
	type rowAt struct {
		segs []string
		n    *Node
		i    int
	}
	var rows []rowAt
	for i, e := range ents {
		p, _ := paths(e)
		rel, ok := strings.CutPrefix(p, g.path)
		if !ok || rel != "" && rel[0] != '.' {
			continue
		}
		rel = strings.TrimPrefix(rel, ".")
		switch {
		case g.kv:
			name, val, _ := strings.Cut(e.Value, "=")
			n := leaf(e, name)
			n.Cells = []string{val}
			rows = append(rows, rowAt{nil, n, i})
		case g.list:
			n := leaf(e, e.Value)
			n.Cells = nil
			rows = append(rows, rowAt{nil, n, i})
		case rel == "":
			rows = append(rows, rowAt{nil, leaf(e, g.label), i})
		default:
			segs := strings.Split(rel, ".")
			field := segs[len(segs)-1]
			rows = append(rows, rowAt{segs[:len(segs)-1], leaf(e, field), i})
		}
	}
	if len(rows) == 0 {
		return nil
	}
	// Rows by field rank, then as they came; a branch's sub-branches
	// after its rows.
	rank := func(n *Node) int {
		if i := slices.Index(leafOrder, n.Label); i >= 0 {
			return i
		}
		return len(leafOrder)
	}
	if !g.kv && !g.list {
		slices.SortStableFunc(rows, func(a, b rowAt) int {
			return cmp.Or(cmp.Compare(len(a.segs), len(b.segs)), cmp.Compare(rank(a.n), rank(b.n)), cmp.Compare(a.i, b.i))
		})
	}
	branches := map[string]*Node{}
	for _, r := range rows {
		parent, id := root, ""
		for _, s := range r.segs {
			id += "." + s
			b := branches[id]
			if b == nil {
				b = &Node{Label: s}
				branches[id] = b
				parent.Children = append(parent.Children, b)
			}
			parent = b
		}
		parent.Children = append(parent.Children, r.n)
	}
	count(root)
	root.Open = len(rows) <= 12
	return root
}

// count writes each branch's number of values after its label
// ("certificates (12)") and returns it.
func count(n *Node) int {
	if len(n.Children) == 0 {
		return 1
	}
	t := 0
	for _, c := range n.Children {
		t += count(c)
	}
	n.Label = fmt.Sprintf("%s (%d)", n.Label, t)
	return t
}

// hashes is the branch of every similarity hash: the file's, then each
// section's by its offset, labelled with the section's name.
func hashes(ents []*session.Entry) *Node {
	type hashRow struct {
		n       *Node
		rank    int
		section bool
	}
	var rows []hashRow
	for _, e := range ents {
		p, sb := paths(e)
		at := -1
		for i, h := range hashLabels {
			if match := func(s string) bool { return strings.HasPrefix(s, "sb.") && strings.HasSuffix(s, "."+h.suffix) }; match(p) || match(sb) ||
				h.suffix == "imphash" && p == "pe.imphash" || h.suffix == "typelib" && p == "dotnet.typelib" {
				at = i
				break
			}
		}
		if at < 0 {
			continue
		}
		h := hashLabels[at]
		n := leaf(e, h.label)
		sec := strings.HasPrefix(h.suffix, "sections.")
		if sec {
			name := "section"
			if len(e.Spans) > 0 && e.Spans[0].Label != "" {
				name = e.Spans[0].Label
			}
			n.Label = name + " " + h.label
		}
		rows = append(rows, hashRow{n, at, sec})
	}
	if len(rows) == 0 {
		return nil
	}
	slices.SortStableFunc(rows, func(a, b hashRow) int {
		if a.section != b.section {
			return cmp.Compare(btoi(a.section), btoi(b.section))
		}
		if a.section {
			return cmp.Or(cmp.Compare(a.n.Off, b.n.Off), cmp.Compare(a.rank, b.rank))
		}
		return cmp.Compare(a.rank, b.rank)
	})
	root := &Node{Label: FactHashes, Open: len(rows) <= 8} // a section's three each: folded past a few
	for _, r := range rows {
		root.Children = append(root.Children, r.n)
	}
	count(root)
	return root
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
