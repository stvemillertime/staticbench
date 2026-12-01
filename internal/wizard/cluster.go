package wizard

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"staticbench/internal/evidence"
)

// The automatic guard from the cart probes' malware hits.
// A guard taken from the one sample follows its own
// type and size, and so can drop most of its siblings (a small DLL gave
// is_pe_dll and filesize < 256KB while its siblings ran to 553 KB). Once
// the probes of the rule's strings have finished, the wizard knows which
// malware files those strings match: the cluster. The automatic guard is
// then the cluster's format union and its largest member, and the view
// says when the guard in effect leaves cluster members out.

// Member is one malware file the probes of the cart's items matched.
type Member struct {
	SHA256 evidence.BufferID
	Format string // sample.format
	Size   int64
	Items  []evidence.CartID // the cart items whose probes matched it
}

// Cluster is what the cart's probes say about the malware. Probed holds
// the items whose probe is done (their malware hits are complete and in
// Members); Waiting the items whose probe is still queued or running. An
// item in neither (no probe, a failed or a common probe) does not choose
// the cluster.
type Cluster struct {
	Probed  map[evidence.CartID]bool
	Waiting map[evidence.CartID]bool
	Members []Member
}

// Shape is the cluster the rendered rule's strings select, and the guard
// and size it suggests.
type Shape struct {
	// FromCluster: the automatic guard comes from the cluster; otherwise
	// from the sample alone.
	FromCluster bool
	// Members are the selected cluster files, the sample counted once.
	Members []Member
	Formats map[string]int // members per format ("" is "unknown")
	MaxSize int64
	// Need of Probed: a member matched at least Need of the rule's Probed
	// counted strings (and every probed required one).
	Need, Probed int
	Waiting      int // the rule's strings whose probe has not finished
	// Pinned are the members that come from the commonality finder's
	// cluster and not from a probe: the true positives the
	// test holds the rule to, so the guard has to let them through.
	Pinned int
	Guard  string
	Size   int64
}

// clusterSize is the automatic bound over a cluster: the smallest bound
// of at least four times the sample and twice the largest member.
func clusterSize(sample, largest int64) int64 {
	for _, b := range Sizes[1:] {
		if b >= 4*sample && b >= 2*largest {
			return b
		}
	}
	return 0
}

// formatGuard is the one guard every format in fs passes, or "".
func formatGuard(fs map[string]int) string {
	if len(fs) != 1 {
		return ""
	}
	for f := range fs {
		switch f {
		case "pe":
			// is_pe, never is_pe_dll: whether the members are DLLs is not
			// known, and the gate's small DLL lost two thirds of its siblings
			// to is_pe_dll.
			return "is_pe"
		case "elf":
			return "is_elf"
		case "macho":
			return "is_macho" // a fat Mach-O does not match it, so "macho-fat" gets none
		}
	}
	return ""
}

// admits says whether guard g lets a file of format f through, as far as
// the format tells: is_pe_dll and is_dotnet admit "pe" here, though they
// may still reject a member.
func admits(g, f string) bool {
	switch g {
	case "":
		return true
	case "is_pe", "is_pe_dll", "is_dotnet":
		return f == "pe"
	case "is_elf":
		return f == "elf"
	case "is_macho":
		return f == "macho"
	}
	return true
}

// shape selects the cluster for r's entries.
func (d *Draft) shape(r *Rendered) Shape {
	sh := Shape{Guard: d.Sample.AutoGuard(), Size: d.Sample.AutoSize()}
	if d.Cluster == nil && d.Finder == nil {
		return sh
	}
	self := Member{SHA256: d.Sample.SHA256, Format: d.Sample.Format, Size: d.Sample.Size}
	sh.Members = []Member{self}
	if c := d.Cluster; c != nil {
		d.probed(r, c, &sh)
	}
	if f := d.Finder; f != nil {
		for _, m := range f.Members {
			if !slices.ContainsFunc(sh.Members, func(o Member) bool { return o.SHA256 == m.SHA256 }) {
				sh.Members = append(sh.Members, m)
				sh.Pinned++
			}
		}
	}
	if len(sh.Members) == 1 {
		sh.Members = nil
		return sh // only the sample: its own guard stands
	}
	sh.FromCluster = true
	sh.Formats = map[string]int{}
	for _, m := range sh.Members {
		sh.Formats[m.Format]++
		sh.MaxSize = max(sh.MaxSize, m.Size)
	}
	sh.Guard = formatGuard(sh.Formats)
	sh.Size = clusterSize(d.Sample.Size, sh.MaxSize)
	return sh
}

// probed adds the members the probes of r's strings select to sh.
func (d *Draft) probed(r *Rendered, c *Cluster, sh *Shape) {
	var counted, required []evidence.CartID
	unprobed := 0
	for _, e := range r.Entries {
		if e.Slot != SlotCounted && e.Slot != SlotRequired {
			continue
		}
		f := e.Item.ID
		switch {
		case c.Probed[f] && e.Slot == SlotCounted:
			counted = append(counted, f)
		case c.Probed[f]:
			required = append(required, f)
		case e.Slot == SlotCounted:
			unprobed++
		}
		if c.Waiting[f] {
			sh.Waiting++
		}
	}
	sh.Probed = len(counted) + len(required)
	if sh.Probed == 0 {
		return
	}
	// A member must match every probed required string and enough of the
	// probed counted ones that the unprobed ones could make up the N: a
	// superset of the files the strings match, so the guard never drops a
	// file the rule would otherwise match.
	sh.Need = 0
	if len(counted) > 0 {
		sh.Need = max(r.N-unprobed, 1)
	}
	for _, m := range c.Members {
		if m.SHA256 == d.Sample.SHA256 {
			continue
		}
		n, all := 0, true
		for _, f := range counted {
			if slices.Contains(m.Items, f) {
				n++
			}
		}
		for _, f := range required {
			all = all && slices.Contains(m.Items, f)
		}
		if all && n >= sh.Need {
			sh.Members = append(sh.Members, m)
		}
	}
}

// GuardHint says where the guard in effect came from and which cluster
// members it leaves out, e.g. "guard from this sample; 12 cluster members
// are larger than 256KB". It is "" when there is nothing to say (no
// probes, no strings).
func (r Rendered) GuardHint() string {
	sh := r.Shape
	var parts []string
	switch {
	case sh.FromCluster:
		parts = append(parts, fmt.Sprintf("guard from %d cluster members (%s; %s)",
			len(sh.Members), needText(sh), formatsText(sh.Formats)))
	case sh.Waiting > 0:
		parts = append(parts, fmt.Sprintf("guard from this sample; %d string probe%s still running", sh.Waiting, plural(sh.Waiting)))
	case sh.Probed > 0:
		parts = append(parts, "guard from this sample; no other malware matched the probed strings")
	default:
		return ""
	}
	if sh.FromCluster {
		other, larger := 0, 0
		for _, m := range sh.Members {
			switch {
			case !admits(r.Guard, m.Format):
				other++
			case r.Size > 0 && m.Size >= r.Size:
				larger++
			}
		}
		if other > 0 {
			parts = append(parts, fmt.Sprintf("%d cluster member%s not %s", other, pluralAre(other), guardFormat(r.Guard)))
		}
		if larger > 0 {
			parts = append(parts, fmt.Sprintf("%d cluster member%s larger than %s", larger, pluralAre(larger), SizeLabel(r.Size)))
		}
		if (r.Guard == "is_pe_dll" || r.Guard == "is_dotnet") && sh.Formats["pe"] > 0 {
			parts = append(parts, r.Guard+" is narrower than the cluster's pe")
		}
		if !r.GuardSet && sh.Guard == "" && len(sh.Formats) > 1 {
			parts = append(parts, "no format guard: the members' formats differ")
		}
	}
	return strings.Join(parts, "; ")
}

// HintWarns: the guard in effect leaves cluster members out.
func (r Rendered) HintWarns() bool {
	if !r.Shape.FromCluster {
		return false
	}
	for _, m := range r.Shape.Members {
		if !admits(r.Guard, m.Format) || r.Size > 0 && m.Size >= r.Size {
			return true
		}
	}
	return r.Guard == "is_pe_dll" || r.Guard == "is_dotnet"
}

func needText(sh Shape) string {
	var parts []string
	switch {
	case sh.Probed == 0:
	case sh.Need == 0:
		parts = append(parts, fmt.Sprintf("the %d probed required string%s", sh.Probed, plural(sh.Probed)))
	default:
		parts = append(parts, fmt.Sprintf("≥ %d of %d probed string%s", sh.Need, sh.Probed, plural(sh.Probed)))
	}
	if sh.Pinned > 0 {
		parts = append(parts, fmt.Sprintf("%d pinned by the finder", sh.Pinned))
	}
	return strings.Join(parts, ", ")
}

func formatsText(fs map[string]int) string {
	keys := slices.Collect(maps.Keys(fs))
	slices.SortFunc(keys, func(a, b string) int { return cmp.Or(fs[b]-fs[a], strings.Compare(a, b)) })
	var out []string
	for _, k := range keys {
		out = append(out, fmt.Sprintf("%s %d", cmp.Or(k, "unknown"), fs[k]))
	}
	return strings.Join(out, ", ")
}

func guardFormat(g string) string {
	switch g {
	case "is_pe", "is_pe_dll", "is_dotnet":
		return "pe"
	case "is_elf":
		return "elf"
	case "is_macho":
		return "macho"
	}
	return g
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func pluralAre(n int) string {
	if n == 1 {
		return " is"
	}
	return "s are"
}
