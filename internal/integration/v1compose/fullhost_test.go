package v1compose_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/principalauthn"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Full-host fixture constants: the V1 project, the protected ontology source
// holding the merged V1 projection, and the User-close lifecycle policy.
const (
	fhProject                  = "v1-project"
	fhDeployReviewPolicyDigest = "b9a6bd743228fa512367b18411112dc4ee2ea00575ddb1705a0d707624dbdf33"
)

var (
	fhOntologyRef = nodeRef("ontology/v1-fullhost")
	fhPolicyRef   = nodeRef("lifecycle-policy/v1-fullhost")
	fhOwner       = model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}
)

// fhSeed persists only trusted configuration before any host exists: the
// protected V1 ontology source (the merged edition-1 projection the builder
// verifies) and, for profile L only, the exact User-close lifecycle policy
// that profile needs. It also fixes the CP7 authority facts: one active
// project and the owner's involved grant. The event projection has no
// canonical event for a lifecycle_policy record
// (internal/server/events/storage.go); FH2 records what the owner's watch
// does on a store that holds one, as a labelled diagnostic.
func (h *host) fhSeed() {
	h.t.Helper()
	source, err := v1compose.V1OntologySource()
	if err != nil {
		h.t.Fatal(err)
	}
	body, err := json.Marshal(source)
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := conformance.Seed(h.ctx, h.raw, h.lease, driver.ChangesetHeader{
		Principal: model.PrincipalRef{Kind: "system", ID: "v1-fullhost-ontology-fixture"},
	}, []conformance.FixtureChange{{Ref: fhOntologyRef, Kind: "ontology", Op: model.OpCreate, Body: body, ChangedPaths: []string{"/base"}}}); err != nil {
		h.t.Fatal(err)
	}
	m := h.meta()
	ns := authz.Namespace{StoreID: string(m.StoreID), Incarnation: m.Incarnation, InstallationID: installation, Authority: nodeRef("authority")}
	h.facts = authzfixed.Facts{Namespace: ns,
		Projects: []authzfixed.Project{{Ref: nodeRef(fhProject), Name: fhProject, InstallationID: installation, Active: true}},
		Grants: []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: fhOwner.ID},
			Scope: authz.Scope{Kind: authz.ProjectScope, Ref: nodeRef(fhProject)}, Role: "involved"}},
	}
	if h.opts.profile != v1compose.ProfileL {
		return
	}
	grants := []authzrpc.LifecycleGrant{
		{Principal: fhOwner, Project: nodeRef(fhProject), Type: "issue", FromStatus: "todo", ToStatus: "done", Actions: []authz.Action{authz.Modify, authz.Transition}, Effect: authz.Allow},
		// Replay needs the current transition's grant too; a receipt is never
		// a reusable permission.
		{Principal: fhOwner, Project: nodeRef(fhProject), Type: "issue", FromStatus: "done", ToStatus: "done", Actions: []authz.Action{authz.Modify, authz.Transition}, Effect: authz.Allow},
	}
	policy, err := json.Marshal(authzrpc.LifecyclePolicy{Namespace: ns, Grants: grants})
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := conformance.Seed(h.ctx, h.raw, h.lease, driver.ChangesetHeader{
		Principal: model.PrincipalRef{Kind: "system", ID: "v1-fullhost-authority-fixture"},
	}, []conformance.FixtureChange{{Ref: fhPolicyRef, Kind: "lifecycle_policy", Op: model.OpCreate, Body: policy}}); err != nil {
		h.t.Fatal(err)
	}
}

// fhPermits are the V1 explicit permits for the registry principals the
// binding-aware provider resolves: the sponsored author creates and
// dispatches; the approver and the CI service hold the attest tuples.
func fhPermits() []authzpermits.Tuple {
	owner := authzpermits.Principal{Kind: fhOwner.Kind, ID: fhOwner.ID}
	return authzrpc.V1OrdinaryPermits(authzrpc.V1OrdinaryPrincipals{
		Project:  nodeRef(fhProject),
		Author:   authzpermits.Principal{Kind: "agent", ID: "agent:v1-author", Sponsor: &owner},
		Approver: authzpermits.Principal{Kind: "user", ID: "user:v1-approver"},
		CI:       authzpermits.Principal{Kind: "service", ID: "service:v1-ci"},
	})
}

// fhConfig is the production full-host composition of this host's profile.
func (h *host) fhConfig(facts *authzrpc.MutableFacts) v1compose.Config {
	h.t.Helper()
	v1 := &v1compose.V1{Profile: h.opts.profile, OntologyRef: fhOntologyRef, Permits: fhPermits()}
	if h.opts.profile == v1compose.ProfileL {
		v1.LifecyclePolicy = fhPolicyRef
	}
	return v1compose.Config{
		Host: authzrpc.Config{
			Store: h.store, Lease: h.lease, Facts: facts, Namespace: h.facts.Namespace, DefaultProject: fhProject, Hierarchy: true,
		},
		V1:           v1,
		Installation: installation, Owner: ownerID,
		Floor: h.floor.client(h.t, h.record), Verifier: h.floor.verifier(),
		Issuers:      []*principalauthn.Issuer{h.people, h.build},
		RelyingParty: presence.RelyingParty{ID: rpID, Origins: []string{confirmOrigin}, Timeout: presence.MaxLifetime},
		Operators:    h.operator.Trust(),
		Methods:      []string{"gate.attest"}, HumanTypes: []string{"human"},
		Tracer: h.record, Fence: h.opts.fence,
		Hooks:        owner.Hooks{AfterAdmission: h.hooks.call},
		FloorTimeout: 5 * time.Second,
	}
}

// fhInstall writes the protected registry through the trusted offline host
// operations after Start (each a fenced protected commit) and issues one
// genuine credential per principal through its real issuer: the owner,
// reader and approver humans, the author and worker agents sponsored by the
// owner, and the CI service. The approver enrolls a virtual authenticator.
func (h *host) fhInstall() {
	h.t.Helper()
	for _, issuer := range []*principalauthn.Issuer{h.people, h.build} {
		if _, err := h.app.Registry().PutIssuer(h.ctx, issuer.Entry()); err != nil {
			h.t.Fatal(err)
		}
	}
	sponsor := fhOwner
	for _, id := range []*identity{
		{label: "owner", issuer: h.people, subject: "v1-owner@people", kind: principal.KindUser, node: nodeRef("v1-owner"), nodeType: "human"},
		{label: "reader", issuer: h.people, subject: "v1-reader@people", kind: principal.KindUser, node: nodeRef("v1-reader"), nodeType: "human"},
		{label: "approver", issuer: h.people, subject: "v1-approver@people", kind: principal.KindUser, node: nodeRef("v1-approver"), nodeType: "human"},
		{label: "author", issuer: h.people, subject: "v1-author", kind: principal.KindAgent, node: nodeRef("v1-author"), nodeType: "agent", sponsor: &sponsor},
		{label: "worker", issuer: h.people, subject: "v1-worker", kind: principal.KindAgent, node: nodeRef("v1-worker"), nodeType: "agent", sponsor: &sponsor},
		{label: "ci", issuer: h.build, subject: "v1-ci", kind: principal.KindService, node: nodeRef("v1-ci"), nodeType: "ci_verifier"},
	} {
		h.addIdentity(id, nil, nil)
	}
	h.enroll(h.ids["approver"])
	h.ev.readback("install", "registry principals issued through the real issuers", map[string]any{
		"principals":  []string{"user:v1-owner", "user:v1-reader", "user:v1-approver", "agent:v1-author (sponsor user:v1-owner)", "agent:v1-worker (sponsor user:v1-owner)", "service:v1-ci"},
		"layerDigest": h.app.Layer().Layer.Digest, "profile": h.app.Profile()})
}

// fhKey derives a stable 32-hex idempotency key for a full-host write.
func fhKey(label string) string { return idemKey("fullhost/" + label) }

// fhParams adds the ordinary leaf's _meta: the V1 project, and for writes
// the idempotency key with full results.
func fhParams(params map[string]any, key string) map[string]any {
	out := map[string]any{}
	for k, v := range params {
		out[k] = v
	}
	meta := map[string]any{"project": fhProject}
	if key != "" {
		meta["idempotencyKey"], meta["return"] = key, "full"
	}
	out["_meta"] = meta
	return out
}

// fhCall sends one ordinary request with the V1 project _meta.
func (h *host) fhCall(step, who, method string, params map[string]any, key string) reply {
	h.t.Helper()
	return h.call(step, who, method, fhParams(params, key))
}

// fhCommit decodes a write result.
func (h *host) fhCommit(step string, r reply, results int) model.Commit {
	h.t.Helper()
	h.ok(step, r)
	var commit model.Commit
	if err := json.Unmarshal(r.Result, &commit); err != nil {
		h.t.Fatalf("%s: decode commit: %v", step, err)
	}
	if results >= 0 && len(commit.Results) != results {
		h.t.Fatalf("%s: commit has %d results, want %d: %s", step, len(commit.Results), results, r.Response)
	}
	return commit
}

func idObject(id string) map[string]any { return map[string]any{"id": id} }

// fhSealedInstance reads a generated gate's sealed instance from the
// checkpoint plane (labelled readback through the raw store).
func (h *host) fhSealedInstance(step string, gate string) gatestate.Instance {
	h.t.Helper()
	key, err := gatestate.InstanceKey(nodeRef(gate))
	if err != nil {
		h.t.Fatal(err)
	}
	cp, err := h.raw.(driver.CheckpointStore).LoadCheckpoint(h.ctx, key)
	if err != nil || cp.Generation == 0 {
		h.t.Fatalf("%s: no sealed instance for gate %s (%v)", step, gate, err)
	}
	instance, err := gatestate.DecodeInstance(cp.Payload)
	if err != nil {
		h.t.Fatalf("%s: decode the sealed instance: %v", step, err)
	}
	h.ev.readback(step, "sealed gate instance", map[string]any{"key": key, "generation": cp.Generation, "instance": instance})
	return instance
}

// requireReleased requires that the request's response frame was staged,
// admitted and written through the owner's publication fence.
func (h *host) requireReleased(step string, mark uint64, method string) {
	h.t.Helper()
	request, events := h.requestEvents(mark, method)
	order := kinds(events)
	if !subsequence(order, publication.EventStage, publication.EventAdmit, publication.EventWriteBegin, publication.EventWriteEnd) {
		h.t.Fatalf("%s: response of %s was not released through the fence: %s", step, method, joined(order))
	}
	h.ev.readback(step, "release through the owner fence", map[string]any{"request": request, "order": order})
}

// watchFrame is one NDJSON frame of the owner's watch stream.
type watchFrame struct {
	Raw            json.RawMessage
	SubscriptionID string `json:"subscriptionId"`
	Cursor         string `json:"cursor"`
	Events         []struct {
		Type     string         `json:"type"`
		Category string         `json:"category"`
		Details  map[string]any `json:"details"`
	} `json:"events"`
}

// reset reports a terminal watch.reset and its snapshot cursor.
func (f watchFrame) reset() (bool, string) {
	for _, event := range f.Events {
		if event.Type == "watch.reset" {
			cursor, _ := event.Details["snapshotCursor"].(string)
			return true, cursor
		}
	}
	return false, ""
}

// watchStream is one attached watch stream read on its own goroutine.
type watchStream struct {
	frames chan watchFrame
	errs   chan error
	cancel context.CancelFunc
}

func (w *watchStream) close() { w.cancel() }

// fhAttach POSTs the subscription to the owner's watch route with the
// caller's bearer and reads NDJSON frames.
func (h *host) fhAttach(step, who, subscription string) *watchStream {
	h.t.Helper()
	w, status, refusal, err := h.attachWatch(who, subscription)
	if err != nil {
		h.t.Fatalf("%s: attach the watch stream: HTTP %d %s (%v)", step, status, refusal, err)
	}
	return w
}

// attachWatch attaches a watch stream without failing the test: it returns
// the stream, or the HTTP status and refusal body.
func (h *host) attachWatch(who, subscription string) (*watchStream, int, []byte, error) {
	body, err := json.Marshal(map[string]any{"subscriptionId": subscription})
	if err != nil {
		return nil, 0, nil, err
	}
	ctx, cancel := context.WithCancel(h.ctx)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.app.WatchURL(), bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, 0, nil, err
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+h.ids[who].token)
	res, err := (&http.Client{}).Do(req)
	if err != nil {
		cancel()
		return nil, 0, nil, err
	}
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/x-ndjson") {
		raw, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		cancel()
		return nil, res.StatusCode, raw, errors.New("the watch stream was refused")
	}
	w := &watchStream{frames: make(chan watchFrame, 16), errs: make(chan error, 1), cancel: cancel}
	// A cell that fails with the stream attached must not hold the
	// listener's graceful shutdown open (cleanups run before the host's).
	h.t.Cleanup(w.close)
	go func() {
		defer res.Body.Close()
		reader := bufio.NewReader(res.Body)
		for {
			line, err := reader.ReadBytes('\n')
			if len(bytes.TrimSpace(line)) != 0 {
				var frame watchFrame
				if jerr := json.Unmarshal(line, &frame); jerr != nil {
					w.errs <- jerr
					return
				}
				frame.Raw = append(json.RawMessage(nil), bytes.TrimSpace(line)...)
				w.frames <- frame
			}
			if err != nil {
				w.errs <- err
				return
			}
		}
	}()
	return w, res.StatusCode, nil, nil
}

// next returns the next frame, or fails after timeout or a stream end.
func (h *host) nextFrame(step string, w *watchStream, timeout time.Duration) watchFrame {
	h.t.Helper()
	select {
	case frame := <-w.frames:
		h.ev.readback(step, "watch frame (public stream)", json.RawMessage(frame.Raw))
		return frame
	case err := <-w.errs:
		// A frame read before the stream ended is delivered first.
		select {
		case frame := <-w.frames:
			w.errs <- err
			h.ev.readback(step, "watch frame (public stream)", json.RawMessage(frame.Raw))
			return frame
		default:
		}
		h.t.Fatalf("%s: the watch stream ended before the frame: %v", step, err)
	case <-time.After(timeout):
		h.t.Fatalf("%s: no watch frame within %s", step, timeout)
	}
	return watchFrame{}
}

// fhOpenWatch subscribes the caller to every readable event and attaches the
// stream, following terminal resets (ontology boundaries of a fresh store)
// from their snapshot cursor, until a snapshot frame arrives.
func (h *host) fhOpenWatch(step, who string) (*watchStream, watchFrame) {
	h.t.Helper()
	from := ""
	for attempt := 1; attempt <= 4; attempt++ {
		params := map[string]any{"filter": map[string]any{}}
		if from != "" {
			params["from"] = from
		}
		r := h.call(step+"/subscribe", who, "event.subscribe", params)
		var opened struct {
			SubscriptionID string `json:"subscriptionId"`
			Cursor         string `json:"cursor"`
		}
		if err := json.Unmarshal(h.ok(step+"/subscribe", r), &opened); err != nil || opened.SubscriptionID == "" {
			h.t.Fatalf("%s: subscribe result %s (%v)", step, r.Response, err)
		}
		w := h.fhAttach(step, who, opened.SubscriptionID)
		frame := h.nextFrame(step+"/first-frame", w, 10*time.Second)
		if reset, cursor := frame.reset(); reset {
			w.close()
			if cursor == "" {
				h.t.Fatalf("%s: terminal reset without a snapshot cursor: %s", step, frame.Raw)
			}
			from = cursor
			continue
		}
		return w, frame
	}
	h.t.Fatalf("%s: the watch kept resetting", step)
	return nil, watchFrame{}
}

// fhProbeWatch opens a watch like fhOpenWatch without failing the test and
// reports what happened: the subscription, each frame kind, a refusal or a
// stream end. It is diagnostics only.
func (h *host) fhProbeWatch(step, who string) map[string]any {
	h.t.Helper()
	result := map[string]any{}
	var frames []string
	from := ""
	for attempt := 1; attempt <= 4; attempt++ {
		params := map[string]any{"filter": map[string]any{}}
		if from != "" {
			params["from"] = from
		}
		r := h.call(fmt.Sprintf("%s/subscribe-%d", step, attempt), who, "event.subscribe", params)
		if r.Error != nil {
			result["subscribeError"] = r.Error.Data.Code
			break
		}
		var opened struct {
			SubscriptionID string `json:"subscriptionId"`
		}
		if err := json.Unmarshal(r.Result, &opened); err != nil {
			result["subscribeDecodeError"] = err.Error()
			break
		}
		w, status, refusal, err := h.attachWatch(who, opened.SubscriptionID)
		if err != nil {
			result["attachStatus"], result["attachRefusal"] = status, string(refusal)
			break
		}
		select {
		case frame := <-w.frames:
			h.ev.readback(step, "diagnostic watch frame", json.RawMessage(frame.Raw))
			reset, cursor := frame.reset()
			w.close()
			if reset {
				frames = append(frames, "reset")
				from = cursor
				continue
			}
			frames = append(frames, "snapshot")
			result["snapshot"] = true
		case err := <-w.errs:
			w.close()
			result["streamEnded"] = err.Error()
		case <-time.After(10 * time.Second):
			w.close()
			result["timeout"] = true
		}
		break
	}
	result["frames"] = frames
	return result
}

// fhRebindN closes the owner term on this store, stops the owner listener,
// and composes profile N on the same store and lease.
func (h *host) fhRebindN(step string) {
	h.t.Helper()
	if _, err := h.app.Close(h.ctx); err != nil {
		h.t.Fatal(err)
	}
	if err := h.app.Shutdown(h.ctx); err != nil {
		h.t.Fatal(err)
	}
	h.base = ""
	if h.trusted != nil {
		h.trusted.Close()
		h.trusted = nil
	}
	n, err := v1compose.NewProfileN(h.ctx, v1compose.NConfig{Store: h.store, Lease: h.lease, Installation: installation,
		OntologyRef: fhOntologyRef, Issuers: []*principalauthn.Issuer{h.people, h.build}, DefaultProject: fhProject})
	if err != nil {
		h.t.Fatal(err)
	}
	h.n = n
	h.base, err = n.Serve()
	if err != nil {
		h.t.Fatal(err)
	}
	h.ev.host(strings.TrimPrefix(h.base, "http://"), h.meta())
	h.ev.readback(step, "profile N composed on the same store and lease", map[string]any{"profile": n.Profile(), "layerDigest": n.Layer().Layer.Digest, "listen": h.base, "durableStops": n.Stops()})
}
