package workflow

import (
	"context"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ListItems reads the caller's current items, including blocked and closed
// ones. Unlike load, this read never collects receipts or writes a checkpoint.
func (p *Provider) ListItems(ctx context.Context, by model.PrincipalRef, project string, meta model.WriteMeta) ([]ItemView, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	value, _, err := p.readState(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(value.Items))
	for id, item := range value.Items {
		if item.Project == project {
			ids = append(ids, id)
		}
	}
	return p.listItems(ctx, value, by, meta, ids)
}

// ListItemsForScope intersects the pinned provider image with certified member
// IDs. It retains the provider's owner check across physical partitions and
// includes blocked and closed items for the gate list.
func (p *PinnedScopeReady) ListItemsForScope(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta, members map[string]bool) ([]ItemView, error) {
	if p == nil || p.provider == nil || members == nil {
		return nil, driver.ErrUnsupported
	}
	ids := make([]string, 0, len(members))
	for id, member := range members {
		if member && p.state.Items[id].ID != "" {
			ids = append(ids, id)
		}
	}
	meta.Project = ""
	return p.provider.listItems(ctx, p.state, by, meta, ids)
}

func (p *Provider) listItems(ctx context.Context, value persisted, by model.PrincipalRef, meta model.WriteMeta, ids []string) ([]ItemView, error) {
	if _, _, err := principalScope(by, effectiveAgent(by, meta)); err != nil {
		return nil, fail("invalid_params", "invalid principal")
	}
	sort.Strings(ids)
	items := make([]ItemView, 0, len(ids))
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		item := value.Items[id]
		if p.authorized(item, by, meta) != nil {
			continue
		}
		items = append(items, p.itemViewIn(value, item))
	}
	return items, nil
}
