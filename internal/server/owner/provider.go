package owner

import (
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

// StopProvider refuses a stopped credential at authentication admission. It
// wraps the composition's existing provider; the authn package is unchanged.
// The stop key of a bearer is publication.CredentialKey(token). A stopped key
// receives authn.ErrUnauthenticated on every route before any dispatch, both
// before and after the wrapped provider runs, so a stop that commits while
// the provider is verifying still refuses the request.
type StopProvider struct {
	inner  authn.Provider
	stops  publication.StopSet
	tracer publication.Tracer
	after  func(context.Context, publication.Key)
}

// NewStopProvider wraps inner with the stop-set lookup.
func NewStopProvider(inner authn.Provider, stops publication.StopSet, tracer publication.Tracer) (*StopProvider, error) {
	if nilValue(inner) || nilValue(stops) {
		return nil, errors.New("owner: provider and stop set are required")
	}
	return &StopProvider{inner: inner, stops: stops, tracer: tracer}, nil
}

// Authenticate implements authn.Provider.
func (p *StopProvider) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	key := publication.CredentialKey(token)
	if err := p.refuse(key); err != nil {
		return model.PrincipalRef{}, err
	}
	principal, err := p.inner.Authenticate(ctx, token)
	if err != nil {
		return model.PrincipalRef{}, err
	}
	if err := p.refuse(key); err != nil {
		return model.PrincipalRef{}, err
	}
	if p.after != nil {
		p.after(ctx, key)
	}
	return principal, nil
}

func (p *StopProvider) refuse(key publication.Key) error {
	record, stopped := p.stops.Denied(key)
	if !stopped {
		return nil
	}
	if p.tracer != nil {
		p.tracer.Trace(publication.Event{Source: SourceOwner, Kind: EventAuthRefused, Keys: []publication.Key{key}, Term: record.Term, Sequence: record.Sequence, Stream: record.StopID, Error: "stopped"})
	}
	return authn.ErrUnauthenticated
}
