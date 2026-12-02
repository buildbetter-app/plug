package owner

import (
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

// StopGuards returns the authentication admission guards of the keyed stop
// set. The stop key of a bearer is publication.CredentialKey(token); the
// token is used only to derive it and is never logged or retained. A
// stopped key is refused with authn.ErrUnauthenticated before the inner
// provider runs (Before) and again after it admitted the credential
// (After), so a stop that commits while the provider is verifying still
// refuses the request. after, when non-nil, runs once the key passed both
// checks (a trusted evidence hook); it never runs for a refused request.
func StopGuards(stops publication.StopSet, tracer publication.Tracer, after func(context.Context, publication.Key)) (authn.Guards, error) {
	if nilValue(stops) {
		return authn.Guards{}, errors.New("owner: a stop set is required")
	}
	refuse := func(key publication.Key) error {
		record, stopped := stops.Denied(key)
		if !stopped {
			return nil
		}
		if tracer != nil {
			tracer.Trace(publication.Event{Source: SourceOwner, Kind: EventAuthRefused, Keys: []publication.Key{key}, Term: record.Term, Sequence: record.Sequence, Stream: record.StopID, Error: "stopped"})
		}
		return authn.ErrUnauthenticated
	}
	return authn.Guards{
		Before: func(_ context.Context, token string) error {
			return refuse(publication.CredentialKey(token))
		},
		After: func(ctx context.Context, token string, _ model.PrincipalRef, _ *authn.Credential) error {
			key := publication.CredentialKey(token)
			if err := refuse(key); err != nil {
				return err
			}
			if after != nil {
				after(ctx, key)
			}
			return nil
		},
	}, nil
}

// NewStopProvider wraps inner with the stop guards through authn.Guard. The
// result implements authn.CredentialProvider exactly when inner does, so a
// composed host keeps the issuer-verified credential that protected routes
// resolve (the authn package is unchanged by the owner).
func NewStopProvider(inner authn.Provider, stops publication.StopSet, tracer publication.Tracer) (authn.Provider, error) {
	return newStopProvider(inner, stops, tracer, nil)
}

func newStopProvider(inner authn.Provider, stops publication.StopSet, tracer publication.Tracer, after func(context.Context, publication.Key)) (authn.Provider, error) {
	if nilValue(inner) {
		return nil, errors.New("owner: provider and stop set are required")
	}
	guards, err := StopGuards(stops, tracer, after)
	if err != nil {
		return nil, err
	}
	return authn.Guard(inner, guards), nil
}
