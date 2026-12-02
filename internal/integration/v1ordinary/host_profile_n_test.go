package v1ordinary_test

import (
	"net"
	"net/http/httptest"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

// bindNoAuthorizer composes Profile N on the open store: the stock
// no-authorizer ordinary binding. It is the authn-only composition of
// internal/integration/apikey.New (API-key admission over the real
// HTTP/RPC/core slice: pipeline.Writer and service.Service bound by
// rpc.BindService, rpc.New in authenticated mode, no authorizer) with the
// installed V1 catalog and edition-2 layer, and its ontology audit, in place
// of the stock catalog. No V1 extension is installed: there is no typed route
// and no permit, and no authorization narrows any ordinary method, so
// bead.link, bead.unlink and tx.apply patches reach the Writer. Every refusal
// on this host therefore comes from the Writer's own protection, which must
// hold under any authorizer because authorization only narrows. As with
// apikey.New, authn refuses every scoped principal (every Agent) when no
// authorizer is installed, so this host admits Users and Services only.
func (f *fixture) bindNoAuthorizer(options hostOptions) {
	f.t.Helper()
	installed := service.NewOntology(f.spec.Snapshot.Effective)
	writer := pipeline.New(f.store, f.lease,
		pipeline.WithOntology(installed),
		pipeline.WithOntologyAudit(service.NewTrackedOntologyAudit(service.StaticOntologySource(ontologySource))),
	)
	domain := service.New(f.store, f.lease, writer, service.WithOntology(installed))
	registry, err := rpc.NewRegistry()
	if err != nil {
		f.t.Fatal(err)
	}
	if err := rpc.BindService(registry, domain); err != nil {
		f.t.Fatal(err)
	}
	m := f.meta()
	server, err := rpc.New(registry, rpc.Config{Incarnation: m.Incarnation, OntologyRevision: model.Natural64(1), DefaultProject: project, AuthMode: "authenticated"})
	if err != nil {
		f.t.Fatal("compose no-authorizer host:", err)
	}
	admission, err := authn.New(authn.Config{Provider: f.keys})
	if err != nil {
		f.t.Fatal(err)
	}
	handler, err := httpjson.New(server, admission, httpjson.Config{})
	if err != nil {
		f.t.Fatal(err)
	}
	listener := httptest.NewServer(handler)
	addr, ok := listener.Listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		listener.Close()
		f.t.Fatalf("host listener must be 127.0.0.1, got %v", listener.Listener.Addr())
	}
	name := "v1-profile-" + profileName(options)
	f.app, f.api, f.composed, f.hostName = nil, listener, options, name
	line := object{"cell": f.cell, "engine": f.engine.name, "host": name, "listen": addr.String(), "store_id": m.StoreID,
		"incarnation": m.Incarnation, "head": m.Head, "lease_epoch": f.lease.Epoch(), "extensions": 0, "authorizer": "none",
		"binding": "stock no-authorizer ordinary binding: the internal/integration/apikey.New authn-only composition with the installed V1 catalog, edition-2 layer and ontology audit: pipeline.Writer (no authorizer), service.Service, rpc.BindService, rpc.New authenticated, API-key authentication",
		"profile": profileName(options), "ontology_source": ontologySource.ID}
	if f.spec.Layer != nil {
		line["edition2_layer_digest"] = f.spec.Layer.Digest
	}
	if f.pgIdentity != nil {
		line["postgres"] = f.pgIdentity
	}
	f.record("hosts.jsonl", line)
}
