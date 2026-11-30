package scoperehearsal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/server/transport/inprocess"
)

func TestMarkedDumpChecksWholeLedgerAccessForEveryPage(t *testing.T) {
	ctx := t.Context()
	path, _, _ := migratedShadow(t, 1)
	key, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var restricted, revokeDuringProof atomic.Bool
	var verified atomic.Int64
	const challenge = "scratch-archive-access"
	runtime, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current",
		Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
		Auth:     authn.Config{AuthorizationInstalled: restricted.Load},
		RestorePresence: restore.PresenceVerifierFunc(func(_ context.Context, method, digest string, proof restore.Presence) error {
			signature, _ := proof["proof"].(string)
			raw, err := base64.StdEncoding.DecodeString(signature)
			if err != nil || proof["challenge"] != challenge || !ed25519.Verify(key, []byte(challenge+method+digest), raw) {
				return errors.New("invalid archive signature")
			}
			verified.Add(1)
			if revokeDuringProof.Load() {
				restricted.Store(true)
			}
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close(ctx)
	c, err := client.New(inprocess.New(runtime.RPC), "Current", "archive-fixture")
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := restore.Dump(ctx, runtime.Store, "head")
	if err != nil {
		t.Fatal(err)
	}
	proof := map[string]any{"mode": "presence_check", "challenge": challenge, "proof": base64.StdEncoding.EncodeToString(ed25519.Sign(secret, []byte(challenge+"admin.dump"+hashBytes(raw))))}
	call := func(cursor string) (client.Result, error) {
		params := map[string]any{"history": "head", "pageSize": 256, "humanPresence": proof}
		if cursor != "" {
			params["cursor"] = cursor
		}
		return c.Call(ctx, "admin.dump", params, "")
	}
	first, err := call("")
	var page struct {
		DumpID   string
		Data     []byte
		NextPage int
	}
	if err != nil || json.Unmarshal(first.JSON, &page) != nil || len(page.Data) != 256 || page.DumpID == "" || page.NextPage != 1 {
		t.Fatalf("first authorized archive page missing: %v", err)
	}
	refused := func(cursor string) {
		t.Helper()
		reply, err := call(cursor)
		var denial *wire.Error
		if !errors.As(err, &denial) || denial.Data.Code != "forbidden" || len(reply.JSON) != 0 || len(denial.Data.Details) != 0 {
			t.Fatalf("expected whole-ledger refusal without archive metadata: %v", err)
		}
	}
	restricted.Store(true)
	refused("")
	refused(page.DumpID + ":1")
	if verified.Load() != 1 {
		t.Fatal("restricted archive request reached the presence verifier")
	}
	restricted.Store(false)
	revokeDuringProof.Store(true)
	refused(page.DumpID + ":1")
	if !restricted.Load() || verified.Load() != 2 {
		t.Fatal("authorization did not change during page delivery")
	}
}
