package fixtures_test

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const project = "v0-fixture"
const sourceID = "ontology/v0-fixture"
const scopeID = "v0-scope"
const archiveChallenge = "v0-fixture-presence"
const archiveProof = "disposable archive fixture"

// Source: engdocs/design/plug/spec/minimal-document.json.
// Git blob: 71205e3ca28e2dbe4fdb33e970e294e0342586df.
//
//go:embed testdata/minimal-document.json
var minimalDocument []byte

func TestFixtures(t *testing.T) {
	switch os.Getenv("V0_FIXTURE_MODE") {
	case "serve":
		serve(t)
	case "document", "marked-document":
		doc := ontology.DefaultDocument()
		if os.Getenv("V0_FIXTURE_MODE") == "marked-document" {
			doc = ontology.DeclaredDefaultDocument()
		}
		must(t, json.NewEncoder(os.Stdout).Encode(doc))
	case "":
		var doc struct {
			Format string `json:"format"`
		}
		must(t, json.Unmarshal(minimalDocument, &doc))
		sum := sha256.Sum256(minimalDocument)
		if hex.EncodeToString(sum[:]) != "297160ad38dfbc012990f63caf9d656cf372a9ba1c791a06aeccad2fff1838aa" {
			t.Fatal("minimal document differs from the pinned design blob")
		}
		if doc.Format != "plug.ontology/2" {
			t.Fatalf("unexpected minimal document format %q", doc.Format)
		}
	default:
		t.Fatal("unknown fixture mode")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func loopback(t *testing.T, endpoint string) {
	t.Helper()
	u, err := url.Parse(endpoint)
	must(t, err)
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.Port() == "7788" || u.Port() == "55433" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		t.Fatal("fixture endpoints must use an isolated loopback port")
	}
}

func serve(t *testing.T) {
	ctx := t.Context()
	driverName := "postgres"
	dsn := os.Getenv("V0_FIXTURE_DB")
	if os.Getenv("V0_FIXTURE_PROFILE") == "sqlite-bootstrap" {
		driverName = "sqlite"
		home, err := os.UserHomeDir()
		must(t, err)
		if dsn != filepath.Join(home, "rehearsal-source.sqlite") || !filepath.IsAbs(home) {
			t.Fatal("expected the disposable rehearsal source in the fixture process home")
		}
	} else {
		db, err := url.Parse(dsn)
		if err != nil || db.Scheme != "postgres" || db.Hostname() != "127.0.0.1" || db.Port() == "" ||
			db.Port() == "55433" || db.Port() == "7788" || db.User == nil || db.User.Username() != "postgres" ||
			db.RawQuery != "sslmode=disable" || !slices.Contains([]string{"/v0_unmarked", "/v0_marked", "/v0_r", "/v0_r_copy", "/v0_target"}, db.Path) {
			t.Fatal("expected an isolated loopback PostgreSQL fixture DSN")
		}
	}
	cfg := composition.Config{Driver: driverName, DSN: dsn, Project: project, Address: composition.DefaultAddress, AuthMode: "anonymous"}
	cfg.RestorePresence = restore.PresenceVerifierFunc(func(_ context.Context, method, digest string, p restore.Presence) error {
		_, err := hex.DecodeString(digest)
		allowed := slices.Contains([]string{"admin.dump", "admin.restore.begin", "admin.restore.chunk", "admin.restore.finish"}, method)
		if !allowed || len(digest) != 64 || err != nil || p["mode"] != "presence_check" || p["challenge"] != archiveChallenge || p["proof"] != archiveProof {
			return errors.New("fixture archive presence refused")
		}
		return nil
	})
	var token string
	switch os.Getenv("V0_FIXTURE_PROFILE") {
	case "bootstrap", "sqlite-bootstrap":
	case "genesis":
		cfg.NativeImportOntology = true
	case "stored", "scoped", "scoped-archive":
		cfg.Ontology = &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID(sourceID, "0"))}
		if os.Getenv("V0_FIXTURE_PROFILE") != "stored" {
			cfg.DefaultScope = &model.ScopeSelector{Type: "collection", ID: scopeID}
		}
		if os.Getenv("V0_FIXTURE_PROFILE") == "scoped" {
			owner := model.PrincipalRef{Kind: "user", ID: "user:v0-fixture"}
			keys := authnapikey.New(authnapikey.Config{})
			issued, err := keys.Issue(owner, time.Now().Add(time.Hour))
			must(t, err)
			token = issued.Token
			cfg.AuthMode = "authenticated"
			cfg.Auth = authn.Config{Provider: keys}
			cfg.NodeReadAccess = func(_ context.Context, by model.PrincipalRef, _ driver.Reader, _ model.Ref) error {
				if by.Kind != owner.Kind || by.ID != owner.ID {
					return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
				}
				return nil
			}
			cfg.Ontology.AuthorizeRead = func(_ context.Context, by model.PrincipalRef, _ model.ResourceRef, _ string) error {
				if by.Kind != owner.Kind || by.ID != owner.ID {
					return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
				}
				return nil
			}
		}
	default:
		t.Fatal("unknown fixture profile")
	}
	rt, err := composition.Open(ctx, cfg)
	must(t, err)
	defer func() { _ = rt.Close(context.Background()) }()
	meta, err := rt.Store.Meta(ctx)
	must(t, err)
	listener, err := rt.Listen(ctx, composition.DefaultAddress, nil)
	must(t, err)
	address := listener.Addr().String()
	endpoint := "http://" + address
	loopback(t, endpoint)
	err = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"endpoint": endpoint, "storeId": meta.StoreID, "incarnation": meta.Incarnation,
		"head": meta.Head, "token": token, "pid": os.Getpid(),
	})
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- listener.Serve() }()
	_, err = io.Copy(io.Discard, os.Stdin)
	must(t, err)
	must(t, rt.Close(ctx))
	if serveErr := <-done; serveErr != nil && !errors.Is(serveErr, net.ErrClosed) && !errors.Is(serveErr, context.Canceled) && !errors.Is(serveErr, http.ErrServerClosed) {
		must(t, serveErr)
	}
}
