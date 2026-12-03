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
// refuses the request. An admission that passes After is reported to the
// owner's record of the request's own bearer, when the owner bound one to
// the request context, so the credential's watch session learns its
// reported expiry at the request's transport admission.
func StopGuards(stops publication.StopSet, tracer publication.Tracer) (authn.Guards, error) {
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
		After: func(ctx context.Context, token string, principal model.PrincipalRef, credential *authn.Credential) error {
			key := publication.CredentialKey(token)
			if err := refuse(key); err != nil {
				return err
			}
			observeAdmission(ctx, key, principal, credential)
			return nil
		},
	}, nil
}

// NewStopProvider wraps inner with the stop guards through authn.Guard. The
// result implements authn.CredentialProvider exactly when inner does, so a
// composed host keeps the issuer-verified credential that protected routes
// resolve (the authn package is unchanged by the owner).
func NewStopProvider(inner authn.Provider, stops publication.StopSet, tracer publication.Tracer) (authn.Provider, error) {
	if nilValue(inner) {
		return nil, errors.New("owner: provider and stop set are required")
	}
	guards, err := StopGuards(stops, tracer)
	if err != nil {
		return nil, err
	}
	return authn.Guard(inner, guards), nil
}
