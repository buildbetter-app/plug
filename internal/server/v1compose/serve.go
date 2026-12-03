package v1compose

import (
	"context"
	"errors"
	"net"
	"net/http"
)

// served is one loopback listener serving an http.Server.
type served struct {
	server *http.Server
	url    string
	done   chan error
}

// serve listens on 127.0.0.1:0 and serves server until shutdown.
func serve(server *http.Server) (*served, error) {
	if server == nil {
		return nil, errors.New("v1compose: no HTTP server to serve")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &served{server: server, url: "http://" + listener.Addr().String(), done: make(chan error, 1)}
	go func() {
		err := server.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		s.done <- err
	}()
	return s, nil
}

// shutdown stops accepting connections, waits for active requests and
// returns the server's own error, if any. When the graceful shutdown fails
// (ctx ends while a long stream such as a watch is still open), it closes
// every remaining connection before returning, so no listener or connection
// outlives the dropped handle.
func (s *served) shutdown(ctx context.Context) error {
	if err := s.server.Shutdown(ctx); err != nil {
		closeErr := s.server.Close()
		<-s.done
		return errors.Join(err, closeErr)
	}
	return <-s.done
}
