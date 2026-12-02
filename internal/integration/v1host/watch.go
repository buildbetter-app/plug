package v1host

import (
	"context"
	"errors"
	"net/http"

	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
)

// ErrWatchNotMounted is returned by Host.Watch when the host has no watch
// transport: HostConfig.Watch is nil until the fence leaf's transport is
// composed.
var ErrWatchNotMounted = errors.New("v1host: no watch transport is mounted")

// WatchFrame is one frame of a watch stream: its sequence in the stream
// and its exact bytes.
type WatchFrame struct {
	Seq   uint64
	Bytes []byte
}

// WatchStream is one open watch subscription.
type WatchStream interface {
	Next(context.Context) (WatchFrame, error)
	Close() error
}

// WatchTransport opens watch streams on a host's public route with a
// host-issued credential.
type WatchTransport interface {
	Open(ctx context.Context, cred *Credential, params map[string]any) (WatchStream, error)
}

// WatchMount mounts a watch transport on one bind. It runs after the
// composition is built and before HostConfig.WrapHandler, receives the
// composition and its public handler, and returns the transport and the
// handler to serve (the given one, or one that adds the watch route).
// BindContext.URL is the base URL the handler will be served on.
type WatchMount func(ctx context.Context, b BindContext, comp *authzrpc.Composition, handler http.Handler) (WatchTransport, http.Handler, error)
