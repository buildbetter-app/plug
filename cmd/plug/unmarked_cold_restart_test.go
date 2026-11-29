package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func coldBaseline(t *testing.T, source string) map[string]s4Order {
	t.Helper()
	path := s4ScratchFile(t, filepath.Join(filepath.Dir(filepath.Dir(source)), "baseline-e8bb-coldstart.txt"))
	raw, err := os.ReadFile(path)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != "3bee4b006536fd616ec9cb5c4b3306648f5b2de0bc8840d43f1b70da7bac4d18" {
		t.Fatalf("coordinator cold-start baseline digest mismatch: %v", err)
	}
	result := map[string]s4Order{}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "e8bb-copy" {
			continue
		}
		if len(f) != 6 || f[4] != "rev" || f[5] != "3080" {
			t.Fatal("invalid baseline observation")
		}
		n, err := strconv.Atoi(f[2])
		if err != nil || n < 0 {
			t.Fatal("invalid baseline count")
		}
		result[f[1]] = s4Order{First: f[3], All: f[3], Count: n}
	}
	if len(result) != 3 {
		t.Fatal("expected all three coordinator observations")
	}
	return result
}

type coldHealth struct {
	Role, Driver, Incarnation string
	Head, LeaseEpoch          uint64
}

func coldCall(t *testing.T, endpoint, project, method, key string, params map[string]any) sqliteRestartResponse {
	t.Helper()
	if params == nil {
		params = map[string]any{}
	}
	meta := map[string]any{"project": project}
	if key != "" {
		meta["idempotencyKey"] = fmt.Sprintf("%x", sha256.Sum256([]byte("cold-restart/"+key)))
	}
	params["_meta"] = meta
	// Send the exact wire request, including the explicit slug, to both
	// servers. A client-side schema refusal would not exercise the control.
	tr, err := client.NewHTTP(client.HTTPConfig{Server: endpoint, Timeout: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	raw, err := tr.RoundTrip(t.Context(), s4JSON(t, map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
	if err != nil {
		t.Fatalf("stock %s transport: %v", method, err)
	}
	var reply sqliteRestartResponse
	if err := json.Unmarshal(raw, &reply); err != nil || reply.JSONRPC != "2.0" || reply.ID != 1 || (reply.Error == nil) == (len(reply.Result) == 0) {
		t.Fatalf("invalid stock %s reply: %v", method, err)
	}
	return reply
}

func coldOpen(t *testing.T, binary, dir, kind, project string) (*plugServerProcess, coldHealth) {
	t.Helper()
	start := time.Now()
	s := startPlugServerBinary(t, dir, false, binary)
	t.Cleanup(func() { s.stop(t) })
	h := coldReadHealth(t, s.endpoint, kind, project)
	t.Logf("cold start to active %s head=%d leaseEpoch=%d elapsed=%s", kind, h.Head, h.LeaseEpoch, time.Since(start))
	return s, h
}

func coldReadHealth(t *testing.T, endpoint, kind, project string) coldHealth {
	t.Helper()
	var h coldHealth
	raw := coldCall(t, endpoint, project, "admin.health", "", nil).result(t)
	if err := json.Unmarshal(raw, &h); err != nil || h.Driver != kind || h.Role != "active" || h.Incarnation == "" || h.LeaseEpoch == 0 {
		t.Fatalf("stock health: driver=%s role=%s head=%d, err=%v", h.Driver, h.Role, h.Head, err)
	}
	return h
}

type coldCheckpoint struct {
	generation uint64
	digest     [32]byte
}

// Observe physical bytes without opening the ledger through either version's
// bootstrap code. The server has stopped before each post-write observation.
func coldReadCheckpoint(t *testing.T, kind, dsn string) driver.Checkpoint {
	t.Helper()
	engine := "sqlite"
	query := "SELECT generation, payload FROM checkpoints WHERE key=?"
	var namespace any = driver.SourcePlaneWorkflowNamespaceV1
	if kind == "postgres" {
		engine = "pgx"
		query = "SELECT generation::text, payload FROM plug_postgres.checkpoints WHERE key=$1"
		namespace = []byte(driver.SourcePlaneWorkflowNamespaceV1)
	} else {
		u := url.URL{Scheme: "file", Path: dsn, RawQuery: "mode=ro"}
		dsn = u.String()
	}
	db, err := sql.Open(engine, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var cp driver.Checkpoint
	if err := db.QueryRowContext(t.Context(), query, namespace).Scan(&cp.Generation, &cp.Payload); err != nil {
		t.Fatalf("read %s workflow checkpoint: %v", kind, err)
	}
	return cp
}

func coldSourceCheckpoint(t *testing.T, path string) coldCheckpoint {
	t.Helper()
	cp := coldReadCheckpoint(t, "sqlite", path)
	if cp.Generation != 1 {
		t.Fatalf("bound workflow generation %d", cp.Generation)
	}
	_, logicalRevision, logical, err := driver.ReadSourcePlaneCheckpointEnvelope(cp)
	if err != nil || logicalRevision != 1 {
		t.Fatalf("bound workflow envelope at logical revision %d: %v", logicalRevision, err)
	}
	// Check the active graph without decoding the immutable source record list.
	empty := map[string]bool{}
	err = model.VisitJSONObject(logical, func(name string, raw []byte) error {
		if name != "items" && name != "runs" {
			return nil
		}
		if empty[name] {
			return fmt.Errorf("duplicate %s section", name)
		}
		empty[name] = true
		return model.VisitJSONObject(raw, func(string, []byte) error { return fmt.Errorf("unexpected active %s", name) })
	})
	if err != nil || !empty["items"] || !empty["runs"] {
		t.Fatalf("source workflow inventory: %v", err)
	}
	return coldCheckpoint{cp.Generation, sha256.Sum256(cp.Payload)}
}

func coldRefusal(t *testing.T, resp sqliteRestartResponse, code string) wire.Error {
	t.Helper()
	if resp.Error == nil || resp.Error.Data.Code != code || len(resp.Result) != 0 {
		t.Fatalf("expected typed %s refusal, got error=%v", code, resp.Error)
	}
	err := *resp.Error
	err.Data.TraceID = ""
	return err
}

func TestUnmarkedScratchStockColdRestartAfterWrites(t *testing.T) {
	source := os.Getenv("PLUG_S4_SCRATCH_SQLITE")
	if source == "" {
		t.Skip("requires the coordinator's staged unmarked SQLite backup and deployed control")
	}
	baseline := coldBaseline(t, source)
	control := s4StockControl(t)
	if s4FileDigest(t, control) != deployedPlugSHA256 {
		t.Fatal("cold-start baseline requires the pinned e8bb81232 executable")
	}
	type observations struct {
		before, restarted map[string]s4Order
		health            coldHealth
		slug, provider    wire.Error
	}
	// Project discovery may open storage through the candidate driver. Keep its
	// disposable copy separate from both stock executables.
	projects := scratchProjects(t, stageUnmarkedScratch(t, source, s4ScratchSHA))
	var deployed observations
	for i, binary := range []string{control, plugBinary(t)} {
		role := []string{"deployed", "candidate"}[i]
		t.Run(role, func(t *testing.T) {
			db := stageUnmarkedScratch(t, source, s4ScratchSHA)
			// Preserve the stock default project from the pinned config.
			const project = "ops"
			dir := stockScratchConfig(t, "sqlite", db, project)
			cp := coldSourceCheckpoint(t, db)
			s, h := coldOpen(t, binary, dir, "sqlite", project)
			if h.Head != 3080 {
				t.Fatalf("copy head %d, want 3080", h.Head)
			}
			before := s4Ready(t, binary, s.endpoint, projects)
			for p, want := range baseline {
				if got := before[p]; got != want {
					t.Errorf("initial project %x ready signature %+v, want %+v", sha256.Sum256([]byte(p)), got, want)
				}
			}
			const title = "Unmarked cold restart rehearsal"
			create := coldCall(t, s.endpoint, project, "bead.create", "create", map[string]any{"type": "issue", "fields": map[string]any{"title": title}})
			var commit model.Commit
			if err := json.Unmarshal(create.result(t), &commit); err != nil || create.Meta.Replayed || len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" || commit.Revision != model.Natural64(h.Head+1) {
				t.Fatalf("ordinary create did not commit at the next revision: %v", err)
			}
			ref := commit.Results[0].Ref
			address := map[string]any{"id": ref.ID}
			slug := coldRefusal(t, coldCall(t, s.endpoint, project, "bead.update", "slug", map[string]any{"id": address, "fields": map[string]any{"title": title}, "slug": "cold-restart-rehearsal"}), "invalid_params")
			// Close the fresh issue through the API. Random IDs minted by the
			// controls stay in storage, while every public ready ID compares literally.
			closeResult := coldCall(t, s.endpoint, project, "bead.close", "close", map[string]any{"id": address})
			var closed model.Commit
			if err := json.Unmarshal(closeResult.result(t), &closed); err != nil || closeResult.Meta.Replayed || len(closed.Results) != 1 || closed.Results[0].Ref != ref || closed.Revision != model.Natural64(h.Head+2) {
				t.Fatalf("close after refused slug changed the expected commit: %v", err)
			}
			params := map[string]any{"filter": map[string]any{"resources": []string{ref.ID}}}
			provider := coldRefusal(t, coldCall(t, s.endpoint, project, "bead.claimNext", "provider-null", params), "unsupported")
			if !strings.Contains(provider.Data.Hint, "joint terminal readiness proof") {
				t.Fatal("unsupported request did not reach the source provider claim boundary")
			}
			warm := s4Ready(t, binary, s.endpoint, projects)
			s.stop(t)
			if after := coldSourceCheckpoint(t, db); after != cp {
				t.Fatal("source refusal changed physical checkpoint bytes or generation")
			}
			s, restarted := coldOpen(t, binary, dir, "sqlite", project)
			if restarted.Head != h.Head+2 || restarted.Incarnation != h.Incarnation || restarted.LeaseEpoch <= h.LeaseEpoch {
				t.Fatal("cold restart lost durable head, incarnation or lease progression")
			}
			var got struct {
				Bead struct {
					ID, Status string
					Fields     map[string]any
					Slug       *string
				}
			}
			raw := coldCall(t, s.endpoint, project, "bead.get", "", map[string]any{"id": address}).result(t)
			if err := json.Unmarshal(raw, &got); err != nil || got.Bead.ID != ref.ID || got.Bead.Status != "closed" || got.Bead.Fields["title"] != title || got.Bead.Slug != nil {
				t.Fatalf("closed issue or refused slug changed on reopen: %v", err)
			}
			post := s4Ready(t, binary, s.endpoint, projects)
			if !reflect.DeepEqual(warm, post) {
				t.Fatal("ordered ready signatures changed across process restart")
			}
			s.stop(t)
			if after := coldSourceCheckpoint(t, db); after != cp {
				t.Fatal("cold restart changed the bound source checkpoint")
			}
			run := observations{before, post, restarted, slug, provider}
			if i == 0 {
				deployed = run
			} else if !reflect.DeepEqual(deployed, run) {
				t.Errorf("deployed and candidate cold health, typed refusal envelopes, or complete ordered ready signatures differ")
			}
		})
	}
}

// A source import with zero active items cannot publish a workflow claim.
// A separate unmarked native store exercises the genuine terminal receipt
// through the same packaged binary, including replay after a process restart.
func TestUnmarkedScratchStockNativeProviderWriteThenColdRestart(t *testing.T) {
	if os.Getenv("PLUG_S4_SCRATCH_SQLITE") == "" {
		t.Skip("requires staged controls")
	}
	control := s4StockControl(t)
	if s4FileDigest(t, control) != deployedPlugSHA256 {
		t.Fatal("expected staged e8bb81232 control")
	}
	for _, kind := range []string{"sqlite", "postgres"} {
		t.Run(kind, func(t *testing.T) {
			for i, binary := range []string{control, plugBinary(t)} {
				role := []string{"deployed", "candidate"}[i]
				t.Run(role, func(t *testing.T) {
					dir := t.TempDir()
					dsn := filepath.Join(dir, "native.db")
					if kind == "postgres" {
						dsn = s4FreshPostgres(t)
					}
					if strings.ContainsAny(dsn, "\r\n") {
						t.Fatal("invalid disposable database address")
					}
					if err := os.Mkdir(filepath.Join(dir, ".plug"), 0700); err != nil {
						t.Fatal(err)
					}
					const project = "restart-rehearsal"
					cfg := "driver: " + kind + "\ndsn: " + dsn + "\nlisten: 127.0.0.1:0\nproject: " + project + "\n"
					if err := os.WriteFile(filepath.Join(dir, ".plug", "config.yaml"), []byte(cfg), 0600); err != nil {
						t.Fatal(err)
					}
					s, h := coldOpen(t, binary, dir, kind, project)
					if h.Head != 0 {
						t.Fatalf("fresh store head %d", h.Head)
					}
					const key = "native-provider"
					claim := coldCall(t, s.endpoint, project, "bead.claimNext", key, nil)
					if !bytes.Equal(claim.result(t), []byte("null")) || claim.Meta.Replayed {
						t.Fatal("expected a fresh terminal null")
					}
					committed := coldReadHealth(t, s.endpoint, kind, project)
					if committed.Head != h.Head+1 || committed.Incarnation != h.Incarnation || committed.LeaseEpoch != h.LeaseEpoch {
						t.Fatalf("terminal claim publication changed health from %+v to %+v", h, committed)
					}
					s.stop(t)
					first := coldReadCheckpoint(t, kind, dsn)
					if first.Generation != 1 {
						t.Fatalf("terminal workflow generation %d, want 1", first.Generation)
					}
					var ns struct {
						Values map[string]struct {
							Revision uint64
							Value    struct {
								Receipts map[string]struct{ Method, Project, Key string }
								Audit    []struct{ Event, Key string }
							}
						}
					}
					if err := json.Unmarshal(first.Payload, &ns); err != nil {
						t.Fatal(err)
					}
					st := ns.Values["workflow/state"]
					if st.Revision != 1 || len(st.Value.Receipts) != 1 || len(st.Value.Audit) != 1 {
						t.Fatal("missing terminal workflow receipt or audit")
					}
					for _, receipt := range st.Value.Receipts {
						want := fmt.Sprintf("%x", sha256.Sum256([]byte("cold-restart/"+key)))
						if receipt.Key != want || receipt.Method != "bead.claimNext" || receipt.Project != project || st.Value.Audit[0].Key != want || st.Value.Audit[0].Event != "workflow.claim_next.empty" {
							t.Fatal("workflow receipt does not belong to the stock claim")
						}
					}
					s, reopened := coldOpen(t, binary, dir, kind, project)
					if reopened.Incarnation != committed.Incarnation || reopened.LeaseEpoch <= committed.LeaseEpoch || reopened.Head != committed.Head {
						t.Fatal("terminal null lost head, incarnation or lease progression")
					}
					page := s4Ready(t, binary, s.endpoint, []string{project})
					if page[project].Count != 0 {
						t.Fatal("terminal null introduced a ready item")
					}
					replay := coldCall(t, s.endpoint, project, "bead.claimNext", key, nil)
					if !bytes.Equal(replay.result(t), []byte("null")) || !replay.Meta.Replayed {
						t.Fatal("stock terminal receipt did not replay after restart")
					}
					s.stop(t)
					if last := coldReadCheckpoint(t, kind, dsn); last.Generation != first.Generation || !bytes.Equal(first.Payload, last.Payload) {
						t.Fatal("cold reopen or replay changed workflow checkpoint bytes")
					}
				})
			}
		})
	}
}
