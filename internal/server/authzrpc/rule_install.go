package authzrpc

import (
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/authz"
)

// InstallRuleSet installs a separately configured explicit rule set (the V1
// permit tuples) for typed decisions: owned-type creates and node.transition,
// at AuthorizeBefore, AuthorizeAfter and AuthorizeReplay alike. They evaluate
// it on the typed chain, the base chain (links and the fixed CP7 component)
// followed by every installed set, through the same authz.Chain machinery.
// Every other route (CP7, lifecycle, hierarchy, claims and reads) keeps the
// exact base chain: an installed set grants nothing to an untyped request,
// and placing it there would only disable the hierarchy adapter's request
// batching and the base chain's finite preparation, multiplying the
// authorization reads of ordinary writes against the Writer's bounded
// event-context snapshot. It is trusted host composition: a HostExtension
// calls it from BindHost, before the dispatcher serves any request. It
// refuses a nil set, a set bound to another namespace, and any call after the
// checker loaded authority facts. HostBinding.Chain and Composition.Chain are
// copies of the base chain taken before extensions run.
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
	c.typedRules = append(append([]authz.RuleSet(nil), c.typedRules...), rules)
	return nil
}

// Chain returns a copy of the typed decision chain: the base chain followed
// by every installed rule set.
func (c *Checker) Chain() authz.Chain {
	chain := c.typedChain()
	chain.Links = append([]authz.Link(nil), c.chain.Links...)
	return chain
}

// typedChain is the chain typed decisions evaluate: the base chain's links,
// budget, namespace and rule sets followed by the installed rule sets, in a
// fresh rule slice.
func (c *Checker) typedChain() authz.Chain {
	chain := c.chain
	chain.Rules = make([]authz.RuleSet, 0, len(c.chain.Rules)+len(c.typedRules))
	chain.Rules = append(append(chain.Rules, c.chain.Rules...), c.typedRules...)
	return chain
}
