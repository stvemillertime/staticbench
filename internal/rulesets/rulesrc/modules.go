package rulesrc

import (
	"fmt"
	"slices"
	"strings"
)

// KnownModules are the modules YARA-X 1.25.0 has. A new YARA-X module goes
// here when the library is updated, and stays unapproved until it is added
// to ApprovedModules too.
var KnownModules = []string{"console", "crx", "cuckoo", "dex", "dotnet", "elf", "hash", "lnk", "macho", "magic", "math", "pe", "string", "time", "vt"}

// ApprovedModules is the allow-list: the only modules a prelude may import
// and so the only ones a rule may use. A rule or rule set that imports or
// names any other module is rejected before it is compiled, even where
// YARA-X would accept it. Adding a module is a decision, made here.
var ApprovedModules = []string{"pe", "elf", "macho", "dotnet", "dex", "lnk", "math", "hash", "time", "string"}

// NeverModules are refused with a reason of their own: console writes a
// line for every call on every scanned file, which breaks the batch paths.
var NeverModules = map[string]string{
	"console": "it logs from inside a scan, which breaks scanning and indexing",
}

// Diag codes of a module rejection.
const (
	CodeBannedModule     = "banned_module"
	CodeUnapprovedModule = "unapproved_module"
)

// ModuleApproved reports whether rules may use module.
func ModuleApproved(module string) bool { return slices.Contains(ApprovedModules, module) }

// IsModuleDiag reports whether d is a module rejection (not a YARA-X
// compile error).
func IsModuleDiag(d Diag) bool {
	return d.Code == CodeBannedModule || d.Code == CodeUnapprovedModule
}

// ModuleRefusal is why module may not be used: the Diag code and title.
// ok is false for an approved module.
func ModuleRefusal(module string) (code, title string, ok bool) {
	if ModuleApproved(module) {
		return "", "", false
	}
	if why, never := NeverModules[module]; never {
		return CodeBannedModule, fmt.Sprintf("module %s is never allowed: %s", module, why), true
	}
	return CodeUnapprovedModule, fmt.Sprintf("module %s is not an approved module (approved: %s)", module, strings.Join(ApprovedModules, ", ")), true
}

// ModuleUse is a condition naming a known module: "console" in
// console.log("x").
type ModuleUse struct {
	Module string
	Line   int
}

// condModules lists the known modules a condition names: a word of
// KnownModules followed by '.' and not after one. A loop variable with a
// module's name would be listed too; nobody writes one.
func condModules(toks []token) []ModuleUse {
	var uses []ModuleUse
	for j, t := range toks {
		if t.kind != tWord || j+1 >= len(toks) || toks[j+1].kind != tPunct || toks[j+1].text != "." {
			continue
		}
		if j > 0 && toks[j-1].kind == tPunct && toks[j-1].text == "." {
			continue
		}
		if !slices.Contains(KnownModules, t.text) {
			continue
		}
		if !slices.ContainsFunc(uses, func(u ModuleUse) bool { return u.Module == t.text }) {
			uses = append(uses, ModuleUse{Module: t.text, Line: t.line})
		}
	}
	return uses
}

func moduleDiag(file string, line int, module, what string) (Diag, bool) {
	code, title, refused := ModuleRefusal(module)
	if !refused {
		return Diag{}, false
	}
	return Diag{Code: code, Title: title, File: file, Line: line,
		Text: fmt.Sprintf("error[%s]: %s\n --> %s:%d (%s)", code, title, file, line, what)}, true
}

// moduleDiags are a split file's module rejections: its imports of
// modules that are not approved, and its conditions that name one.
func (p parsed) moduleDiags(file string) []Diag {
	var out []Diag
	for _, im := range p.imports {
		if d, bad := moduleDiag(file, im.Line, im.Module, "import"); bad {
			out = append(out, d)
		}
	}
	for _, r := range p.rules {
		for _, u := range r.Mods {
			if d, bad := moduleDiag(file, u.Line, u.Module, "rule "+r.Name); bad {
				out = append(out, d)
			}
		}
	}
	return out
}

// CheckModules returns the module rejections of rule source src compiled
// against prelude: text as typed, before any import is stripped. A source
// the splitter cannot read has none here; the compiler's own ban and the
// check of the compiled rules' imports still stand behind it.
func CheckModules(prelude, src string) []Diag {
	var out []Diag
	if p, err := split(prelude); err == nil {
		out = append(out, p.moduleDiags(PreludeRel)...)
	}
	if p, err := split(src); err == nil {
		out = append(out, p.moduleDiags(DraftOrigin)...)
	}
	return out
}
