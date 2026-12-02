package v1compose_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/publication"
)

// registryProcess is the external term and floor registry running as its own
// OS process (a re-executed test binary) over its own SQLite file in its own
// directory, outside every Plug store directory. Its trust binding is a
// fixture-only Ed25519 signing key (the owner pins the public half) and a
// fixture-only installation capability key.
type registryProcess struct {
	t            *testing.T
	dir          string
	db           string
	addrFile     string
	logFile      string
	keyFile      string
	capsFile     string
	id           string
	installation string
	storeDirs    []string
	public       ed25519.PublicKey
	capability   []byte

	mu   sync.Mutex
	addr string
	cmd  *exec.Cmd
	pid  int
	runs []registryRun
}

// registryRun records one registry process lifetime for evidence.
type registryRun struct {
	PID       int       `json:"pid"`
	Listen    string    `json:"listen"`
	Started   time.Time `json:"started"`
	Ended     time.Time `json:"ended,omitempty"`
	EndReason string    `json:"endReason,omitempty"`
}

// startRegistry starts the registry process. storeDirs are Plug store
// directories the registry file must stay outside (checked by the registry).
func startRegistry(t *testing.T, installation string, storeDirs ...string) *registryProcess {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "registry")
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
	r := &registryProcess{t: t, dir: dir, db: filepath.Join(dir, "registry.db"), addrFile: filepath.Join(dir, "addr"), logFile: filepath.Join(dir, "registry.log"),
		keyFile: filepath.Join(dir, "signing.key"), capsFile: filepath.Join(dir, "capabilities"), id: "v1compose-registry-" + nonce()[:8],
		installation: installation, storeDirs: storeDirs, public: public, capability: capability}
	if err := os.WriteFile(r.keyFile, []byte(hex.EncodeToString(private.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.capsFile, []byte(installation+" "+hex.EncodeToString(capability)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Register the cleanup first so a launch that fails after starting the
	// child still ends it.
	t.Cleanup(r.terminate)
	r.launch("127.0.0.1:0")
	return r
}

func (r *registryProcess) launch(listen string) {
	r.t.Helper()
	exe, err := os.Executable()
	if err != nil {
		r.t.Fatal(err)
	}
	_ = os.Remove(r.addrFile)
	log, err := os.OpenFile(r.logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		r.t.Fatal(err)
	}
	args := []string{"-db", r.db, "-listen", listen, "-addr-file", r.addrFile, "-registry", r.id,
		"-signing-key-file", r.keyFile, "-capability-file", r.capsFile}
	for _, dir := range r.storeDirs {
		if dir != "" {
			args = append(args, "-store-dir", dir)
		}
	}
	cmd := exec.Command(exe, args...)
	// The child dies with this test process on every exit path, including a
	// go test timeout panic that skips t.Cleanup: the kernel kills it when
	// its parent dies (Linux) and it exits itself once reparented.
	cmd.Env = append(os.Environ(), registryProcessEnv+"=1", parentPIDEnv+"="+strconv.Itoa(os.Getpid()))
	cmd.SysProcAttr = childProcAttr()
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		_ = log.Close()
		r.t.Fatal(err)
	}
	_ = log.Close()
	// Own the child at once, so every failure below ends it through end().
	r.mu.Lock()
	r.cmd, r.pid = cmd, cmd.Process.Pid
	r.runs = append(r.runs, registryRun{PID: cmd.Process.Pid, Started: time.Now().UTC()})
	r.mu.Unlock()
	deadline := time.Now().Add(15 * time.Second)
	var addr string
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(r.addrFile)
		if err == nil && strings.TrimSpace(string(data)) != "" {
			addr = strings.TrimSpace(string(data))
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if addr == "" {
		r.end(syscall.SIGKILL, "no address published")
		r.t.Fatalf("registry process did not publish its address (log %s)", r.logFile)
	}
	if host, _, err := net.SplitHostPort(addr); err != nil || host != "127.0.0.1" {
		r.end(syscall.SIGKILL, "non-loopback address")
		r.t.Fatalf("registry must bind loopback, got %q", addr)
	}
	r.mu.Lock()
	r.addr = addr
	for i := range r.runs {
		if r.runs[i].PID == cmd.Process.Pid {
			r.runs[i].Listen = addr
		}
	}
	r.mu.Unlock()
}

func (r *registryProcess) endpoint() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return "http://" + r.addr
}

func (r *registryProcess) signal(sig syscall.Signal) {
	r.t.Helper()
	r.mu.Lock()
	cmd := r.cmd
	r.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		r.t.Fatal("registry process is not running")
	}
	if err := cmd.Process.Signal(sig); err != nil {
		r.t.Fatalf("signal registry: %v", err)
	}
}

// pause stops the registry process (SIGSTOP) and waits until the kernel
// reports it stopped, so calls made afterwards block until resume.
func (r *registryProcess) pause(t *testing.T) {
	t.Helper()
	r.signal(syscall.SIGSTOP)
	r.waitState(t, func(state byte) bool { return state == 'T' || state == 't' }, "stopped")
}

// resume continues a paused registry process (SIGCONT) and waits until it
// is no longer stopped.
func (r *registryProcess) resume(t *testing.T) {
	t.Helper()
	r.signal(syscall.SIGCONT)
	r.waitState(t, func(state byte) bool { return state != 'T' && state != 't' }, "running")
}

// processState reads the scheduler state letter of the registry process.
func (r *registryProcess) processState() (byte, error) {
	r.mu.Lock()
	pid := r.pid
	r.mu.Unlock()
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	// The command field is parenthesized and may contain spaces; the state
	// letter follows the last closing parenthesis.
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 || end+2 >= len(data) {
		return 0, errors.New("unparseable process stat")
	}
	return data[end+2], nil
}

func (r *registryProcess) waitState(t *testing.T, ok func(byte) bool, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		state, err := r.processState()
		if err == nil && ok(state) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("registry process did not become %s (state %q, %v)", want, state, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// kill ends the registry process abruptly; the address refuses connections.
func (r *registryProcess) kill(t *testing.T) {
	t.Helper()
	r.end(syscall.SIGKILL, "killed")
}

// restart starts a new registry process on the same file and address.
func (r *registryProcess) restart(t *testing.T) {
	t.Helper()
	r.mu.Lock()
	addr := r.addr
	r.mu.Unlock()
	var lastErr error
	for attempt := 0; attempt < 50; attempt++ {
		listener, err := net.Listen("tcp", addr)
		if err == nil {
			_ = listener.Close()
			r.launch(addr)
			return
		}
		lastErr = err
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("registry address %s did not become free: %v", addr, lastErr)
}

func (r *registryProcess) end(sig syscall.Signal, reason string) {
	r.mu.Lock()
	cmd := r.cmd
	r.cmd = nil
	r.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGCONT)
	_ = cmd.Process.Signal(sig)
	done := make(chan struct{})
	go func() { _, _ = cmd.Process.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
	r.mu.Lock()
	for i := range r.runs {
		if r.runs[i].PID == cmd.Process.Pid && r.runs[i].Ended.IsZero() {
			r.runs[i].Ended, r.runs[i].EndReason = time.Now().UTC(), reason
		}
	}
	r.mu.Unlock()
}

func (r *registryProcess) terminate() { r.end(syscall.SIGTERM, "terminated") }

// registrySnapshot is a copy of the registry's SQLite files.
type registrySnapshot map[string][]byte

// snapshot copies the registry files while the process is paused, so the
// copy is a consistent committed state (WAL frames included).
func (r *registryProcess) snapshot(t *testing.T) registrySnapshot {
	t.Helper()
	r.pause(t)
	defer r.resume(t)
	snap := registrySnapshot{}
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(r.db + suffix)
		if err == nil {
			snap[suffix] = data
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	return snap
}

// restoreSnapshot kills the registry, replaces its files with snap (a
// rollback of the external registry) and restarts it on the same address.
func (r *registryProcess) restoreSnapshot(t *testing.T, snap registrySnapshot) {
	t.Helper()
	r.kill(t)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		_ = os.Remove(r.db + suffix)
	}
	for suffix, data := range snap {
		if err := os.WriteFile(r.db+suffix, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.restart(t)
}

// history returns the process lifetimes for evidence.
func (r *registryProcess) history() []registryRun {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]registryRun(nil), r.runs...)
}

func (r *registryProcess) verifier() authorityfloor.Verifier {
	return authorityfloor.Verifier{Registry: r.id, Key: r.public}
}

// client returns an owner-side registry client that verifies every result.
// tracer receives one floor event per call (nil for direct test calls).
func (r *registryProcess) client(t *testing.T, tracer publication.Tracer) authorityfloor.API {
	t.Helper()
	r.mu.Lock()
	addr := r.addr
	r.mu.Unlock()
	client, err := authorityfloor.NewClient(authorityfloor.ClientConfig{
		Addr:     addr,
		Keys:     map[string][]byte{r.installation: r.capability},
		Verifier: r.verifier(),
		Tracer:   tracer,
		Timeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}
