package gen

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"
)

// RuleFile is a synthetic YARA-X rule file.
type RuleFile struct {
	Name string // relative path, e.g. "gen/r0003.yar"
	Src  string
}

// RuleName is the name Rules gives rule i.
func RuleName(i int) string { return fmt.Sprintf("SB_Gen_%05d", i) }

// Rules returns n synthetic YARA-X rules for seed, perFile to a file. They
// carry no imports: like every staticbench rule they compile against the
// prelude, whose modules and is_* helpers they use. The mix is meant to
// look like a real rule set to the scanner:
//
//   - 40% two to four text strings (8–20 random characters) with ascii,
//     wide, nocase or fullword modifiers, "any of them" or "2 of them";
//   - 20% two hex strings with a jump, guarded by filesize;
//   - 10% pe module conditions (sections.len(), imports) plus a string;
//   - 10% a regular expression with a long literal;
//   - 10% a string then math.entropy;
//   - 10% elf or macho guarded strings, and every 50th rule matches a PE
//     that imports kernel32.dll!VirtualAlloc.
//
// Random strings come from a fixed PRNG, so the output is stable.
func Rules(n, perFile int, seed uint64) []RuleFile {
	if perFile <= 0 {
		perFile = 100
	}
	var key [32]byte
	binary.LittleEndian.PutUint64(key[:], seed)
	copy(key[8:], "staticbench/testdata/gen/rules")
	r := rand.New(rand.NewChaCha8(key))
	word := func(lo, hi int) string {
		const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
		b := make([]byte, lo+r.IntN(hi-lo+1))
		for i := range b {
			b[i] = alpha[r.IntN(len(alpha))]
		}
		return string(b)
	}
	hexb := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprintf("%02X", r.IntN(256))
		}
		return strings.Join(parts, " ")
	}
	mods := []string{"", " ascii wide", " nocase", " wide", " fullword"}
	var files []RuleFile
	var b strings.Builder
	flush := func(idx int) {
		if b.Len() > 0 {
			files = append(files, RuleFile{Name: fmt.Sprintf("gen/r%04d.yar", idx), Src: b.String()})
			b.Reset()
		}
	}
	for i := range n {
		if i > 0 && i%perFile == 0 {
			flush(i/perFile - 1)
		}
		fmt.Fprintf(&b, "rule %s : synthetic\n{\n  meta:\n    author = \"sbgen\"\n    description = \"synthetic rule %d\"\n    score = %d\n  strings:\n", RuleName(i), i, r.IntN(101))
		var cond string
		switch k := i % 10; {
		case i%50 == 49:
			fmt.Fprintf(&b, "    $a = \"VirtualAlloc\"\n")
			cond = `is_pe and $a and pe.imports("kernel32.dll", "VirtualAlloc")`
		case k < 4:
			ns := 2 + r.IntN(3)
			for j := range ns {
				fmt.Fprintf(&b, "    $s%d = \"%s\"%s\n", j, word(8, 20), mods[r.IntN(len(mods))])
			}
			cond = []string{"any of them", "2 of them", "is_pe and any of them"}[r.IntN(3)]
		case k < 6:
			fmt.Fprintf(&b, "    $h0 = { %s [1-8] %s }\n    $h1 = { %s ?? %s }\n", hexb(4), hexb(3), hexb(3), hexb(3))
			cond = "is_pe and filesize < 10MB and all of them"
		case k == 6:
			fmt.Fprintf(&b, "    $a = \"%s\"\n", word(8, 16))
			cond = fmt.Sprintf(`is_pe and $a and (pe.sections.len() == %d or pe.imports("kernel32.dll", "%s"))`, 1+r.IntN(12), word(6, 12))
		case k == 7:
			fmt.Fprintf(&b, "    $r = /%s[0-9]{2,4}_%s/\n", word(8, 12), word(2, 4))
			cond = "$r"
		case k == 8:
			fmt.Fprintf(&b, "    $a = \"%s\" wide\n", word(10, 16))
			cond = "$a and math.entropy(0, filesize) > 7.5"
		default:
			fmt.Fprintf(&b, "    $a = \"%s\"\n    $b = { %s }\n", word(8, 16), hexb(6))
			cond = []string{"is_elf and any of them", "is_macho and all of them"}[r.IntN(2)]
		}
		fmt.Fprintf(&b, "  condition:\n    %s\n}\n\n", cond)
	}
	flush((n - 1) / perFile)
	return files
}
