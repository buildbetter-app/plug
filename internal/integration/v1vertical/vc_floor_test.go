package v1vertical_test

// The external term and floor registry as its own OS process: this test
// binary re-executed with vcFloorEnv=1 runs authorityfloor.Main over its own
// SQLite file in its own directory (the v1compose/v1fence pattern,
// internal/integration/v1compose/registry_test.go). The dispatch is an init
// function, so the child never reaches TestMain (v1host.RunWithPostgres
// would start a PostgreSQL container) and engine_test.go stays unchanged.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
)

const (
	vcFloorEnv       = "PLUG_V1VERTICAL_FLOOR_PROCESS"
	vcFloorParentEnv = "PLUG_V1VERTICAL_FLOOR_PARENT_PID"
)

func init() {
	if os.Getenv(vcFloorEnv) != "1" {
		return
	}
	// End with the test process: it is gone once this child is reparented.
	parent := os.Getppid()
	if want, err := strconv.Atoi(os.Getenv(vcFloorParentEnv)); err != nil || want != parent {
		fmt.Fprintln(os.Stderr, "floor child: the starting test process is already gone")
		os.Exit(3)
	}
	go func() {
		for {
			time.Sleep(200 * time.Millisecond)
			if os.Getppid() != parent {
				os.Exit(3)
			}
		}
	}()
	os.Exit(authorityfloor.Main(os.Args[1:], os.Getenv))
}

// vcFloor is one running floor registry child. Its trust binding is a
// fixture-only Ed25519 key (the owner pins the public half) and a
// fixture-only installation capability; neither ever reaches evidence.
type vcFloor struct {
	id           string
	installation string
	public       ed25519.PublicKey
	capability   []byte
	addr         string
	logFile      string
	cmd          *exec.Cmd
}

// startFloor starts the floor registry for installation in its own
// t.TempDir (outside every store directory) and ends it at the end of t.
func startFloor(t *testing.T, rec *v1host.Recorder, installation string) *vcFloor {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "floor")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	capability := make([]byte, 32)
	if _, err := rand.Read(capability); err != nil {
		t.Fatal(err)
	}
	var idBytes [6]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		t.Fatal(err)
	}
	seedHex, capabilityHex := hex.EncodeToString(private.Seed()), hex.EncodeToString(capability)
	for label, secret := range map[string]string{"floor-signing-seed": seedHex, "floor-capability": capabilityHex} {
		if err := rec.Redactor().AddSecret(label, []byte(secret)); err != nil {
			t.Fatal(err)
		}
	}
	f := &vcFloor{id: "v1vertical-floor-" + hex.EncodeToString(idBytes[:]), installation: installation, public: public,
		capability: capability, logFile: filepath.Join(dir, "floor.log")}
	keyFile, capsFile, addrFile := filepath.Join(dir, "signing.key"), filepath.Join(dir, "capabilities"), filepath.Join(dir, "addr")
	if err := os.WriteFile(keyFile, []byte(seedHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(capsFile, []byte(installation+" "+capabilityHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(f.logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	// -store-dir is omitted: v1host.Engine does not expose its SQLite
	// directory, and the floor directory is a separate t.TempDir.
	cmd := exec.Command(exe, "-db", filepath.Join(dir, "floor.db"), "-listen", "127.0.0.1:0", "-addr-file", addrFile,
		"-registry", f.id, "-signing-key-file", keyFile, "-capability-file", capsFile)
	cmd.Env = append(os.Environ(), vcFloorEnv+"=1", vcFloorParentEnv+"="+strconv.Itoa(os.Getpid()))
	cmd.SysProcAttr = vcChildProcAttr()
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	_ = log.Close()
	f.cmd = cmd
	t.Cleanup(f.end)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if f.addr, err = authorityfloor.WaitAddress(ctx, addrFile); err != nil {
		t.Fatalf("the floor registry did not publish its address (log %s): %v", f.logFile, err)
	}
	if host, _, err := net.SplitHostPort(f.addr); err != nil || host != "127.0.0.1" {
		t.Fatalf("the floor registry must bind loopback, got %q", f.addr)
	}
	return f
}

// end stops the child (SIGTERM, then SIGKILL after 5 s).
func (f *vcFloor) end() {
	if f.cmd == nil || f.cmd.Process == nil {
		return
	}
	_ = f.cmd.Process.Signal(syscall.SIGCONT)
	_ = f.cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() { _, _ = f.cmd.Process.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = f.cmd.Process.Kill()
		<-done
	}
	f.cmd = nil
}

func (f *vcFloor) verifier() authorityfloor.Verifier {
	return authorityfloor.Verifier{Registry: f.id, Key: f.public}
}

// client is an owner-side floor client that verifies every result; tracer
// receives one floor event per call.
func (f *vcFloor) client(tracer publication.Tracer) (authorityfloor.API, error) {
	c, err := authorityfloor.NewClient(authorityfloor.ClientConfig{
		Addr: f.addr, Keys: map[string][]byte{f.installation: f.capability}, Verifier: f.verifier(),
		Tracer: tracer, Timeout: 5 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}
