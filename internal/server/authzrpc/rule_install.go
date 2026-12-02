package authzrpc

import (
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/authz"
)

// InstallRuleSet places a separately installed finite rule set in the live
// authorization chain, next to the fixed CP7 component, so the Writer, the
// guarded reads and replay all evaluate it through the same chain. It is
// trusted host composition: a HostExtension calls it from BindHost, before
// the dispatcher serves any request. It refuses a nil set, a set bound to
// another namespace, and any call after the checker loaded authority facts.
// HostBinding.Chain and Composition.Chain are copies taken before extensions
// run; use Checker.Chain for the live chain.
func (c *Checker) InstallRuleSet(rules authz.RuleSet) error {
	if c == nil || nilValue(rules) {
		return fmt.Errorf("authzrpc: rule set is required")
	}
	if c.sealed == nil || c.sealed.Load() {
		return fmt.Errorf("authzrpc: rule sets can only be installed before the checker serves a decision")
	}
	if bound, ok := rules.(interface{ Namespace() authz.Namespace }); ok && bound.Namespace() != c.chain.Namespace {
		return fmt.Errorf("authzrpc: rule set namespace does not match the composition")
	}
	c.chain.Rules = append(append([]authz.RuleSet(nil), c.chain.Rules...), rules)
	return nil
}

// Chain returns a copy of the live chain, including installed rule sets.
func (c *Checker) Chain() authz.Chain {
	chain := c.chain
	chain.Rules = append([]authz.RuleSet(nil), c.chain.Rules...)
	chain.Links = append([]authz.Link(nil), c.chain.Links...)
	return chain
}
