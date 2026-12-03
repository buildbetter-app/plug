package owner

import "context"

// CheckCommit is the owner's ordinary pre-COMMIT callback, the one serveRPC
// binds on every /rpc/v1 dispatch with driver.WithWorkflowScopeAuthority:
// the fence's final term and stop-set comparison
// (publication.Fence.CheckCommit) with its refusals mapped to the typed
// errors the owner answers (a deadline or capacity refusal is a retryable
// busy, a closed term or latched admission a retryable lease_not_held, a
// stopped key unauthenticated). The binding is a single context value, so a
// trusted composition seam that binds its own pre-COMMIT callback for a
// request replaces the owner's; such a callback calls CheckCommit with the
// commit's own context to keep the owner's check and its answers. A check
// that passes marks the request's commit as checked, as the bound callback
// does, so its release answers a published result whose bearer cannot be
// re-admitted with the committed outcome rather than a bare refusal.
func (o *Owner) CheckCommit(ctx context.Context) error { return o.checkCommit(ctx) }
