// The rule source types and helpers are rulesrc's (ADR 0003): the names
// below keep rulesets' callers as they were. Their declarations and
// documentation are in rulesrc.

package rulesets

import (
	"staticbench/internal/engine/yarax"
	"staticbench/internal/rulesets/rulesrc"
)

type (
	Bundle     = rulesrc.Bundle
	BundleRule = rulesrc.BundleRule
	Diag       = rulesrc.Diag
	DraftCheck = rulesrc.DraftCheck
	File       = rulesrc.File
	Guard      = rulesrc.Guard
	Import     = rulesrc.Import
	LexError   = rulesrc.LexError
	MetaPair   = rulesrc.MetaPair
	Note       = rulesrc.Note
	PatternDef = rulesrc.PatternDef
	Ref        = rulesrc.Ref
	Rule       = rulesrc.Rule
	RuleMeta   = rulesrc.RuleMeta
	RuleParts  = rulesrc.RuleParts
	RuleSource = rulesrc.RuleSource
	RuleText   = rulesrc.RuleText
	Set        = rulesrc.Set
	Source     = rulesrc.Source
	Verdict    = rulesrc.Verdict
)

const (
	Check           = rulesrc.Check
	DefaultPrelude  = rulesrc.DefaultPrelude
	DraftOrigin     = rulesrc.DraftOrigin
	DraftsName      = rulesrc.DraftsName
	PreludeRel      = rulesrc.PreludeRel
	ProdName        = rulesrc.ProdName
	RoleDrafts      = rulesrc.RoleDrafts
	RoleProd        = rulesrc.RoleProd
	Scan            = rulesrc.Scan
	ShadowSuffix    = rulesrc.ShadowSuffix
	Skip            = rulesrc.Skip
	StatusDraft     = rulesrc.StatusDraft
	StatusPublished = rulesrc.StatusPublished
	Unknown         = rulesrc.Unknown
)

var (
	ErrNoRule      = rulesrc.ErrNoRule
	AnyFile        = rulesrc.AnyFile
	CacheKey       = rulesrc.CacheKey
	Discover       = rulesrc.Discover
	Files          = rulesrc.Files
	FindRule       = rulesrc.FindRule
	ModuleRefusal  = rulesrc.ModuleRefusal
	ParseRules     = rulesrc.ParseRules
	PreludeImports = rulesrc.PreludeImports
	ReadMeta       = rulesrc.ReadMeta
	RenameRule     = rulesrc.RenameRule
	RuleNames      = rulesrc.RuleNames
	RuleTexts      = rulesrc.RuleTexts
	SetFor         = rulesrc.SetFor
	SetGuard       = rulesrc.SetGuard
	SplitRules     = rulesrc.SplitRules
	StripImports   = rulesrc.StripImports
	TextSource     = rulesrc.TextSource
)

// Load reads a rule set and the prelude at preludePath (rulesrc.Load) and
// gives it the cache key of this YARA-X.
func Load(set Set, preludePath string) (*Source, error) {
	src, err := rulesrc.Load(set, preludePath)
	if err != nil {
		return nil, err
	}
	src.Key = rulesrc.CacheKey(yarax.Version, set.Name, src.Prelude.Raw, src.Files)
	return src, nil
}
