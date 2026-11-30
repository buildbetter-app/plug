package scoperehearsal

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/core/viewops"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/collab"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	serverevents "github.com/buildbetter-app/plugs/internal/server/events"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/server/transport/mcp"
	"github.com/buildbetter-app/plugs/internal/server/transport/stdio"
	"github.com/buildbetter-app/plugs/internal/server/transport/websocket"
	"github.com/buildbetter-app/plugs/internal/server/watch"
	"github.com/buildbetter-app/plugs/internal/server/watchhttp"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	wsclient "golang.org/x/net/websocket"
)

type eventTransportReply struct {
	ID     string          `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *wire.Error     `json:"error"`
}

type eventTransportPage struct {
	SubscriptionID string
	Events         []model.Event
	Cursor         string
}

const eventTransportViewID = "point-grant-view"

type eventTransportView struct{ member string }

func (v eventTransportView) GetView(context.Context, model.PrincipalRef, string) (viewops.Definition, error) {
	return viewops.Definition{Filter: &viewops.Filter{Resources: []string{v.member}}}, nil
}

func eventTransportRequest(ctx context.Context, method, path, token string, body []byte) *http.Request {
	req := httptest.NewRequestWithContext(ctx, method, "http://localhost"+path, bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	return req
}

type eventTransportUpgrade struct {
	*httptest.ResponseRecorder
	conn   net.Conn
	reader *bufio.Reader
}

func (w eventTransportUpgrade) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(w.reader, bufio.NewWriter(w.conn)), nil
}

type eventTransportFlush struct {
	*httptest.ResponseRecorder
	flushed chan struct{}
}

func (w eventTransportFlush) Flush() {
	w.ResponseRecorder.Flush()
	select {
	case w.flushed <- struct{}{}:
	default:
	}
}

func startEventTransportStream(t *testing.T, handler http.Handler, req *http.Request) (*httptest.ResponseRecorder, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(req.Context())
	w := eventTransportFlush{httptest.NewRecorder(), make(chan struct{}, 1)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ServeHTTP(w, req.WithContext(ctx))
	}()
	stop := func() {
		cancel()
		<-done
	}
	t.Cleanup(stop)
	select {
	case <-w.flushed:
	case <-done:
		t.Fatalf("%s stream closed before flushing: status=%d body=%s", req.URL.Path, w.Code, w.Body.Bytes())
	case <-ctx.Done():
		t.Fatalf("%s stream did not flush: %v", req.URL.Path, ctx.Err())
	}
	return w.ResponseRecorder, stop
}

func TestMarkedViewWatchRequiresGenerationForHostViewReader(t *testing.T) {
	ctx := t.Context()
	path, _, _ := migratedShadow(t, 1)
	host, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current", ViewReader: eventTransportView{member: "task-1"},
		Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close(context.Background())
	req := watch.Request{
		Method: watch.MethodViewWatch, ViewID: eventTransportViewID, SessionID: "test-session",
		Principal: model.PrincipalRef{Kind: "user", ID: "viewer"}, Ontology: "1",
	}
	sub, err := host.Watches.Open(ctx, req)
	var denial *model.Error
	if sub != nil || !errors.As(err, &denial) || denial.Data.Code != "authz_unavailable" || !denial.Data.Retryable ||
		denial.Data.Hint != "read policy generation is unavailable" || len(denial.Data.Details) != 0 || host.Watches.WatchCount(req.SessionID) != 0 {
		t.Fatalf("saved-view watch with unverifiable host grants: sub=%v, err=%v", sub, err)
	}
}

func TestMarkedEventAndWatchTransportsRecheckPointGrants(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	path, proof, _ := migratedShadow(t, 1)
	ontologySource := service.StaticOntologySource(model.RefByID("ontology/test", "0"))
	seed, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current",
		Ontology: &composition.OntologyConfig{Source: ontologySource},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer seed.Close(context.Background())
	author := model.PrincipalRef{Kind: "user", ID: "fixture"}
	target := model.ScopeSelector{Type: "group", ID: "scope-now"}
	create := func(key, name string, scope *model.ScopeSelector) model.Commit {
		t.Helper()
		params := service.CreateRequest{
			Type: "issue", Name: name,
			Membership: &model.CreateMembership{Relation: "assigned", Properties: model.LinkProperties{"primary": json.RawMessage("true")}},
		}
		commit, err := seed.Service.Create(ctx, author, params, model.WriteMeta{Scope: scope, IdempotencyKey: strings.Repeat(key, 32)})
		if err != nil || len(commit.Results) != 1 {
			t.Fatalf("create retained event fixture: %+v, %v", commit, err)
		}
		return commit
	}
	controlScope := model.ScopeSelector{Type: "group", ID: "scope-gone"}
	control := create("a", "Visible control", &controlScope).Results[0].Ref.ID
	membership := create("b", "Visible member", &target)
	member := membership.Results[0].Ref.ID
	hidden := create("e", "Denied owner", &target)
	edge := scopemigration.Edge{Kind: "attachment", Relation: "assigned", Source: scopemigration.NodeRef{Type: "issue", ID: member}, Target: scopemigration.NodeRef{Type: "team", ID: target.ID}}
	if err := seed.Close(ctx); err != nil {
		t.Fatal(err)
	}

	reader := model.PrincipalRef{Kind: "user", ID: "user:event-transport-reader"}
	keys := authnapikey.New(authnapikey.Config{})
	key, err := keys.Issue(reader, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	type deliveryProbeKey struct{}
	type pointGrants struct {
		denied     string
		generation uint64
	}
	var grants atomic.Pointer[pointGrants]
	grants.Store(&pointGrants{})
	setDenied := func(id string) {
		grants.Store(&pointGrants{denied: id, generation: grants.Load().generation + 1})
	}
	signingKey := bytes.Repeat([]byte{0x53}, 32)
	// The public read host uses the default image validator. The producing
	// host above is the configured writer for the installed scope ontology.
	runtime, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Former", CursorKey: signingKey,
		AuthMode: "authenticated", Auth: authn.Config{Provider: keys},
		EventAuthorization:   coreevents.AllowAll{},
		ViewReader:           eventTransportView{member: member},
		ReadPolicyGeneration: func(context.Context) (uint64, error) { return grants.Load().generation, nil },
		NodeReadAccess: func(ctx context.Context, caller model.PrincipalRef, current driver.Reader, ref model.Ref) error {
			snapshot := current.Snapshot()
			if !reflect.DeepEqual(caller, reader) || snapshot.Incarnation != proof.Commitment.Pins.Incarnation ||
				snapshot.At == nil || *snapshot.At != hidden.Revision {
				return fmt.Errorf("point policy received the wrong principal or current snapshot")
			}
			if probe, ok := ctx.Value(deliveryProbeKey{}).(func(model.Ref)); ok {
				probe(ref)
			}
			// The collaboration session has a separate, stable scope grant.
			if ref.ID != grants.Load().denied &&
				(ref.ID == control || ref.ID == member || ref.ID == target.ID || ref.ID == "scope-old" || ref.ID == eventTransportViewID) {
				return nil
			}
			return &model.Error{Data: model.ErrorData{Code: "forbidden", Hint: "private point decision", Details: map[string]any{"id": ref.ID}}}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close(context.Background())

	// Pin resume to the sealed migration boundary. The events under test are
	// the ordinary commits after it, produced by the scoped writer above.
	revision := model.Natural64(proof.Commitment.Revision)
	logReader, err := runtime.Store.Read(ctx, driver.View{Incarnation: proof.Commitment.Pins.Incarnation, At: &revision})
	if err != nil {
		t.Fatal(err)
	}
	sets, err := logReader.Changesets(ctx, nil, 100)
	logReader.Close()
	if err != nil || len(sets) == 0 || sets[len(sets)-1].Revision != revision || len(sets[len(sets)-1].Changes) == 0 {
		t.Fatalf("missing migration boundary: %v", err)
	}
	position := coreevents.Position{Incarnation: proof.Commitment.Pins.Incarnation, Revision: revision, Index: model.Natural64(uint64(len(sets[len(sets)-1].Changes) - 1))}
	codec, err := serverevents.NewCursorCodec(signingKey)
	if err != nil {
		t.Fatal(err)
	}
	from := func(method string, filter coreevents.Filter, ontology model.Revision) string {
		t.Helper()
		binding, err := serverevents.BindingFor(method, filter, reader, ontology, "")
		if err != nil {
			t.Fatal(err)
		}
		cursor, err := codec.Encode(position, binding)
		if err != nil {
			t.Fatal(err)
		}
		return cursor
	}
	listParams := map[string]any{"filter": map[string]any{}, "limit": 100, "after": from("event.list", coreevents.Filter{}, "0")}
	watchParams := map[string]any{"filter": map[string]any{}, "from": from("event.subscribe", coreevents.Filter{}, "1")}
	memberFilter := coreevents.Filter{Resources: []string{"bead/" + member}}
	beadParams := map[string]any{"id": model.NodeRefByID(member), "from": from("bead.watch", memberFilter, "1")}
	viewParams := map[string]any{"viewId": eventTransportViewID, "from": from("view.watch", memberFilter, "1")}

	request := func(method string, params any) []byte {
		return testJSON(t, map[string]any{"jsonrpc": "2.0", "id": method, "method": method, "params": params})
	}
	post := func(handler http.Handler, req *http.Request) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", req.URL.Path, w.Code, w.Body.Bytes())
		}
		return w
	}
	decodeReply := func(body []byte, method string) eventTransportReply {
		t.Helper()
		var reply eventTransportReply
		if err := json.Unmarshal(body, &reply); err != nil || reply.ID != method {
			t.Fatalf("%s response: %s (%v)", method, body, err)
		}
		return reply
	}
	result := func(reply eventTransportReply) json.RawMessage {
		t.Helper()
		if reply.Error != nil || len(reply.Result) == 0 {
			t.Fatalf("expected RPC result for %s, got %s", reply.ID, testJSON(t, reply.Error))
		}
		return reply.Result
	}
	httpCall := func(method string, params any, sessionID string) eventTransportReply {
		t.Helper()
		req := eventTransportRequest(ctx, http.MethodPost, httpjson.Path, key.Token, request(method, params))
		if sessionID != "" {
			req.Header.Set("Plug-Session", sessionID)
		}
		return decodeReply(post(runtime.HTTPHandler, req).Body.Bytes(), method)
	}
	var session struct{ SessionID string }
	scope := model.ScopeSelector{Type: "group", ID: "scope-old"}
	if err := json.Unmarshal(result(httpCall("session.open", map[string]any{"_meta": map[string]any{"scope": scope}}, "")), &session); err != nil || session.SessionID == "" {
		t.Fatalf("collaboration session: %+v, %v", session, err)
	}
	identity, err := runtime.Authenticator.Admit(ctx, key.Token)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := runtime.Sessions.SessionContext(ctx, collab.Caller{Principal: identity.Principal()}, session.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	stdioAdapter, err := stdio.New(runtime.RPC, stdio.Config{})
	if err != nil {
		t.Fatal(err)
	}
	stdioCall := func(method string, params any) eventTransportReply {
		t.Helper()
		identityCtx := rpc.WithPrincipal(authn.WithIdentity(ctx, identity), identity.Principal())
		var output bytes.Buffer
		if err := stdioAdapter.Serve(identityCtx, bytes.NewReader(append(request(method, params), '\n')), &output); err != nil {
			t.Fatal(err)
		}
		return decodeReply(output.Bytes(), method)
	}

	wsHandler, err := websocket.New(runtime.RPC, runtime.Authenticator, websocket.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer wsHandler.Close()
	serverPipe, clientPipe := net.Pipe()
	deadline, _ := ctx.Deadline()
	if err := clientPipe.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	wsDone := make(chan error, 1)
	go func() {
		defer serverPipe.Close()
		input := bufio.NewReader(serverPipe)
		req, err := http.ReadRequest(input)
		if err == nil {
			req.RemoteAddr = "127.0.0.1:12345"
			recorder := httptest.NewRecorder()
			wsHandler.ServeHTTP(eventTransportUpgrade{recorder, serverPipe, input}, req.WithContext(ctx))
			if recorder.Body.Len() != 0 {
				err = fmt.Errorf("WebSocket upgrade refused: %d %s", recorder.Code, recorder.Body.Bytes())
			}
		}
		wsDone <- err
	}()
	defer func() {
		clientPipe.Close()
		if err := <-wsDone; err != nil {
			t.Error(err)
		}
	}()
	wsConfig, err := wsclient.NewConfig("ws://localhost"+websocket.Path, "http://localhost")
	if err != nil {
		t.Fatal(err)
	}
	wsConfig.Header.Set("Authorization", "Bearer "+key.Token)
	ws, err := wsclient.NewClient(wsConfig, clientPipe)
	if err != nil {
		t.Fatal(err)
	}
	wsCall := func(method string, params any) eventTransportReply {
		t.Helper()
		if err := wsclient.Message.Send(ws, string(request(method, params))); err != nil {
			t.Fatal(err)
		}
		var payload string
		if err := wsclient.Message.Receive(ws, &payload); err != nil {
			t.Fatal(err)
		}
		return decodeReply([]byte(payload), method)
	}

	mcpHandler, err := mcp.New(runtime.RPC, runtime.Authenticator, mcp.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer mcpHandler.Close()
	init := eventTransportRequest(ctx, http.MethodPost, mcp.Path, key.Token, []byte(`{"jsonrpc":"2.0","id":"initialize","method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"point-grant-fixture","version":"1"}}}`))
	mcpSession := post(mcpHandler, init).Header().Get("MCP-Session-Id")
	if mcpSession == "" {
		t.Fatal("MCP initialization did not return a session")
	}
	mcpCall := func(method string, params any) eventTransportReply {
		t.Helper()
		req := eventTransportRequest(ctx, http.MethodPost, mcp.Path, key.Token, request("tools/call", map[string]any{
			"name": "plug_call", "arguments": map[string]any{"method": method, "params": params},
		}))
		req.Header.Set("MCP-Session-Id", mcpSession)
		reply := decodeReply(post(mcpHandler, req).Body.Bytes(), "tools/call")
		var tool struct {
			Content []struct{ Type, Text string }
			IsError bool
		}
		if err := json.Unmarshal(result(reply), &tool); err != nil || len(tool.Content) != 1 || tool.Content[0].Type != "text" {
			t.Fatalf("MCP result: %+v, %v", tool, err)
		}
		payload := json.RawMessage(tool.Content[0].Text)
		if tool.IsError {
			var failure wire.Error
			if err := json.Unmarshal(payload, &failure); err != nil {
				t.Fatalf("MCP tool error: %s (%v)", payload, err)
			}
			return eventTransportReply{Error: &failure}
		}
		return eventTransportReply{Result: payload}
	}

	// MCP GET streams protocol notifications for their admitted MCP session.
	// Its durable event data is returned by the concurrent event.list tool call.
	sseRequest := func(token string) *http.Request {
		req := eventTransportRequest(ctx, http.MethodGet, mcp.Path, token, nil)
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("MCP-Session-Id", mcpSession)
		return req
	}
	foreign, err := keys.Issue(model.PrincipalRef{Kind: "user", ID: "user:foreign-reader"}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	deniedStream := httptest.NewRecorder()
	mcpHandler.ServeHTTP(deniedStream, sseRequest(foreign.Token))
	refused := decodeReply(deniedStream.Body.Bytes(), "")
	if deniedStream.Code != http.StatusNotFound || refused.Error == nil || refused.Error.Data.Code != "not_found" ||
		len(refused.Result) != 0 || bytes.Contains(deniedStream.Body.Bytes(), []byte(mcpSession)) {
		t.Fatalf("foreign MCP SSE attachment: status=%d body=%s", deniedStream.Code, deniedStream.Body.Bytes())
	}
	sse, stopSSE := startEventTransportStream(t, mcpHandler, sseRequest(key.Token))

	hiddenID := hidden.Results[0].Ref.ID
	readFrame := func(id string, forbidden ...string) eventTransportPage {
		t.Helper()
		stream := watchhttp.WithSession(watchhttp.WithPrincipal(ctx, identity.Principal()), session.SessionID, lifetime)
		req := eventTransportRequest(stream, http.MethodPost, watchhttp.DefaultPath, key.Token, testJSON(t, map[string]any{"subscriptionId": id}))
		w, stop := startEventTransportStream(t, runtime.WatchHTTP, req)
		stop()
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-ndjson" {
			t.Fatalf("watch stream status=%d body=%s", w.Code, w.Body.Bytes())
		}
		page := checkedEventTransportPage(t, bytes.TrimSpace(w.Body.Bytes()), append(forbidden, hiddenID)...)
		if page.SubscriptionID != id {
			t.Fatalf("watch frame subscription=%q, want %q", page.SubscriptionID, id)
		}
		return page
	}
	openWatch := func(method string, params any) string {
		t.Helper()
		var opened struct{ SubscriptionID, Cursor string }
		raw := result(httpCall(method, params, session.SessionID))
		if err := json.Unmarshal(raw, &opened); err != nil || opened.SubscriptionID == "" || opened.Cursor == "" {
			t.Fatalf("%s opening: %s (%v)", method, raw, err)
		}
		return opened.SubscriptionID
	}
	assertProjection := func(page eventTransportPage, wantOwners []string, wantEdge bool) {
		t.Helper()
		var resources []string
		foundEdge := false
		names := map[string]string{control: "Visible control", member: "Visible member"}
		for _, e := range page.Events {
			if e.Durable == nil {
				t.Fatalf("unexpected watch/list event: %+v", e.Control)
			}
			event := e.Durable
			switch event.Type {
			case model.EventBeadCreated:
				var node struct{ ID, Type, Name string }
				if err := json.Unmarshal(testJSON(t, event.After), &node); err != nil || event.Resource != "bead/"+node.ID ||
					node.Type != "issue" || names[node.ID] == "" || node.Name != names[node.ID] {
					t.Fatalf("wrong owner image: %+v, %v", event, err)
				}
				resources = append(resources, node.ID)
			case model.EventEdgeCreated:
				var actual scopemigration.Edge
				const propertyPath = "/links/assigned/scope-now/properties/primary"
				if err := json.Unmarshal(testJSON(t, event.After), &actual); err != nil || foundEdge ||
					event.Resource != "bead/"+member || event.Revision != membership.Revision || model.Natural64(actual.Revision) != membership.Revision ||
					event.Before != nil || actual.Source != edge.Source || actual.Target != edge.Target ||
					actual.Relation != edge.Relation || actual.Kind != edge.Kind || string(actual.Properties["primary"]) != "true" ||
					!slices.Contains(event.Changed, propertyPath) || event.SetBy[propertyPath] != "request" {
					t.Fatalf("wrong typed membership event: %+v, %v", event, err)
				}
				foundEdge = true
			default:
				t.Fatalf("unexpected event type %s", event.Type)
			}
		}
		if !slices.Equal(resources, wantOwners) || foundEdge != wantEdge {
			t.Fatalf("projection owners=%v edge=%t, want owners=%v edge=%t", resources, foundEdge, wantOwners, wantEdge)
		}
	}

	adapters := []struct {
		name string
		call func(string, any) eventTransportReply
	}{{"websocket", wsCall}, {"stdio", stdioCall}, {"mcp", mcpCall}}
	for _, adapter := range adapters {
		// The composed HTTP bridge supplies the collaboration lifetime. Raw
		// WebSocket, stdio and MCP tool calls have no such bridge.
		refused := adapter.call("event.subscribe", watchParams)
		if refused.Error == nil || refused.Error.Data.Code != "invalid_params" || len(refused.Result) != 0 ||
			!strings.Contains(refused.Error.Data.Hint, "trusted connection/session lifetime") {
			t.Fatalf("%s watch opening: %+v", adapter.name, refused)
		}
	}
	if count := runtime.Watches.WatchCount(session.SessionID); count != 0 {
		t.Fatalf("unsupported transports opened %d collaboration watches", count)
	}

	var endCursor, queued string
	for _, phase := range []struct {
		name, revoke string
		member, edge bool
	}{
		{"granted", "", true, true},
		{"target_revoked", target.ID, true, false},
		{"owner_revoked", member, false, false},
	} {
		t.Logf("Checking %s", phase.name)
		setDenied(phase.revoke)
		switch phase.revoke {
		case target.ID:
			// The snapshot was queued while the target was still readable.
			assertProjection(readFrame(queued, target.ID), []string{control, member}, false)
		case member:
			page := readFrame(queued, member, "Visible member")
			if len(page.Events) != 2 || page.Events[1].Control == nil {
				t.Fatalf("owner revocation requires a bounded reset, got %+v", page.Events)
			}
			reset := page.Events[1].Control
			details, ok := reset.Details.(model.WatchResetDetails)
			if reset.Type != model.EventWatchReset || reset.Resource != "" || !ok ||
				details.Reason != "visibility_changed" || details.SubscriptionID != queued || details.SnapshotCursor != page.Cursor {
				t.Fatalf("queued owner revocation returned an invalid reset: %+v", reset)
			}
			page.Events = page.Events[:1]
			assertProjection(page, []string{control}, false)
		}
		raw := result(httpCall("event.list", listParams, ""))
		page := checkedEventTransportPage(t, raw, hiddenID, phase.revoke)
		owners := []string{control}
		if phase.member {
			owners = append(owners, member)
		}
		assertProjection(page, owners, phase.edge)
		if endCursor == "" {
			endCursor = page.Cursor
		} else if endCursor != page.Cursor {
			t.Fatal("point revocation changed the continuation position")
		}
		for _, adapter := range adapters {
			if got := result(adapter.call("event.list", listParams)); !bytes.Equal(got, raw) {
				t.Fatalf("%s changed the canonical event.list projection: %s", adapter.name, got)
			}
		}
		watchPage := readFrame(openWatch("event.subscribe", watchParams), phase.revoke)
		// The two methods sign different cursors over the same projected
		// event positions. All other fields must survive the watch adapter.
		if !slices.EqualFunc(page.Events, watchPage.Events, func(a, b model.Event) bool {
			if a.Durable == nil || b.Durable == nil {
				return false
			}
			left, right := *a.Durable, *b.Durable
			left.Cursor, right.Cursor = "", ""
			return reflect.DeepEqual(left, right)
		}) {
			t.Fatalf("watch and event.list returned different events in %s", phase.name)
		}
		var memberOwners []string
		if phase.member {
			memberOwners = []string{member}
		}
		assertProjection(readFrame(openWatch("bead.watch", beadParams), phase.revoke), memberOwners, phase.edge)
		assertProjection(readFrame(openWatch("view.watch", viewParams), phase.revoke), memberOwners, phase.edge)
		if phase.member {
			queued = openWatch("event.subscribe", watchParams)
		}
	}
	t.Run("revoked_between_membership_endpoints_at_delivery", func(t *testing.T) {
		setDenied("")
		filter := coreevents.Filter{Resources: []string{"bead/" + member}, Types: []string{string(model.EventEdgeCreated)}}
		params := map[string]any{"filter": map[string]any{"resources": filter.Resources, "events": filter.Types}, "from": from("event.subscribe", filter, "1")}
		id := openWatch("event.subscribe", params)
		sourceSeen, revoked := false, false
		probe := func(ref model.Ref) {
			if ref.ID == member {
				sourceSeen = true
			}
			if ref.ID == target.ID && sourceSeen && !revoked {
				setDenied(member)
				revoked = true
			}
		}
		// Only this HTTP handoff receives the probe. Opening and background
		// polling use the collaboration lifetime and cannot trigger it.
		stream := context.WithValue(ctx, deliveryProbeKey{}, probe)
		stream = watchhttp.WithSession(watchhttp.WithPrincipal(stream, identity.Principal()), session.SessionID, lifetime)
		req := eventTransportRequest(stream, http.MethodPost, watchhttp.DefaultPath, key.Token, testJSON(t, map[string]any{"subscriptionId": id}))
		w := post(runtime.WatchHTTP, req)
		if !revoked || w.Header().Get("Content-Type") != "application/x-ndjson" || w.Body.Len() != 0 {
			t.Fatalf("revoked membership released event bytes or a cursor: source=%t revoked=%t body=%s", sourceSeen, revoked, w.Body.Bytes())
		}
	})
	viewID := eventTransportViewID
	setDenied(viewID)
	refused = httpCall("view.watch", viewParams, session.SessionID)
	if refused.Error == nil || refused.Error.Data.Code != "not_found" || refused.Error.Data.Retryable || len(refused.Result) != 0 ||
		len(refused.Error.Data.Details) != 0 || strings.Contains(refused.Error.Data.Hint, viewID) ||
		strings.Contains(refused.Error.Data.Hint, "private point decision") {
		t.Fatalf("revoked saved view did not fail closed: %s", testJSON(t, refused))
	}
	stopSSE()
	if sse.Code != http.StatusOK || sse.Header().Get("Content-Type") != "text/event-stream" || sse.Body.Len() != 0 {
		t.Fatalf("MCP SSE stream status=%d body=%s", sse.Code, sse.Body.Bytes())
	}
	head, err := runtime.Store.Meta(ctx)
	if err != nil || head.Head != hidden.Revision || runtime.Watches.WatchCount(session.SessionID) != 0 {
		t.Fatalf("transport calls changed the ledger head or retained a watch: %v (%v)", head.Head, err)
	}
}

func checkedEventTransportPage(t *testing.T, raw []byte, forbidden ...string) eventTransportPage {
	t.Helper()
	var page eventTransportPage
	if err := json.Unmarshal(raw, &page); err != nil || page.Cursor == "" || page.Events == nil {
		t.Fatalf("invalid event page: %s (%v)", raw, err)
	}
	for _, token := range append(forbidden, "scope-gone", "Denied owner", "private point decision") {
		if token != "" && bytes.Contains(raw, []byte(token)) {
			t.Fatalf("event page disclosed %q: %s", token, raw)
		}
	}
	return page
}
