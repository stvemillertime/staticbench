package rulesets

import (
	"fmt"

	"staticbench/internal/engine/yarax"
	"staticbench/internal/rulesets/rulesrc"
)

// CompileText compiles rule source against prelude in memory, in the given
// namespace, without the compiled-rules cache: the corpus test's draft
// and its shadows, which change on every edit. Import lines
// are stripped as for a set. The result carries Rules (with guards) like
// any compiled set; its Hash is the cache key it would have had.
func CompileText(namespace, prelude, src string) (*Compiled, error) {
	s, err := rulesrc.TextSource(namespace, prelude, src)
	if err != nil {
		return nil, err
	}
	s.Key = rulesrc.CacheKey(yarax.Version, namespace, prelude, s.Files)
	lexErr := s.Prepare()
	if err := rejection(s); err != nil {
		return nil, err
	}
	c := &Compiled{Source: s}
	if err := c.compile(); err != nil {
		return nil, err
	}
	if lexErr != nil {
		c.Yara.Destroy()
		return nil, fmt.Errorf("rulesets: %s: splitting rules: %w", namespace, lexErr)
	}
	if err := s.ComputeRules(); err != nil {
		c.Yara.Destroy()
		return nil, err
	}
	if err := c.checkNames(); err != nil {
		c.Yara.Destroy()
		return nil, err
	}
	return c, nil
}
