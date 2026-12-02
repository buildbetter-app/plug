package owner

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// TestPublicationContextDropsRequestValues checks that a journal publication
// does not inherit the caller's keys or pre-COMMIT callback, keeps the trace
// attribution, and still ends with the caller's context.
func TestPublicationContextDropsRequestValues(t *testing.T) {
	refused := errors.New("caller's fence check")
	caller := publication.WithKeys(context.Background(), publication.CredentialKey("token-caller"))
	caller = publication.WithRequest(caller, "request-1")
	caller = publication.WithConnection(caller, "connection-1")
	caller = driver.WithWorkflowScopeAuthority(caller, func(context.Context) error { return refused })
	caller, cancelCaller := context.WithTimeout(caller, time.Minute)
	defer cancelCaller()
	if err := driver.ValidateWorkflowScopeAuthority(caller); !errors.Is(err, refused) {
		t.Fatalf("the caller context should carry its callback: %v", err)
	}

	ctx, release := publicationContext(caller)
	defer release()
	if keys := publication.KeysFrom(ctx); len(keys) != 0 {
		t.Fatalf("publication context kept the caller's keys: %v", keys)
	}
	if err := driver.ValidateWorkflowScopeAuthority(ctx); err != nil {
		t.Fatalf("publication context kept the caller's pre-COMMIT callback: %v", err)
	}
	if publication.RequestFrom(ctx) != "request-1" || publication.ConnectionFrom(ctx) != "connection-1" {
		t.Fatalf("publication context lost the trace attribution: %q %q", publication.RequestFrom(ctx), publication.ConnectionFrom(ctx))
	}
	want, _ := caller.Deadline()
	if got, ok := ctx.Deadline(); !ok || !got.Equal(want) {
		t.Fatalf("publication context deadline = %v %v, want %v", got, ok, want)
	}
	cancelCaller()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("publication context did not end with the caller")
	}
}
