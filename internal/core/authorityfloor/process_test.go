package authorityfloor

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// registryProcessEnv switches the test binary into the registry process.
const registryProcessEnv = "AUTHORITY_FLOOR_TEST_REGISTRY_PROCESS"

func TestMain(m *testing.M) {
	if os.Getenv(registryProcessEnv) == "1" {
		os.Exit(Main(os.Args[1:], os.Getenv))
	}
	os.Exit(m.Run())
}

// processFiles writes the fixture key files and returns the process flags.
func processFiles(t *testing.T, signer Signer) (dir string, args []string, addrFile string) {
	t.Helper()
	dir = t.TempDir()
	keyFile := filepath.Join(dir, "signing.key")
	capabilityFile := filepath.Join(dir, "capabilities")
	if err := WriteSigningKeyFile(keyFile, signer.Key); err != nil {
		t.Fatalf("write signing key: %v", err)
	}
	if err := WriteCapabilityFile(capabilityFile, testCapabilities()); err != nil {
		t.Fatalf("write capabilities: %v", err)
	}
	addrFile = filepath.Join(dir, "registry.addr")
	args = []string{
		"-db", filepath.Join(dir, "registry", "floor.db"), "-listen", "127.0.0.1:0", "-addr-file", addrFile,
		"-registry", signer.Registry, "-signing-key-file", keyFile, "-capability-file", capabilityFile,
	}
	return dir, args, addrFile
}

type registryProcess struct {
	cmd    *exec.Cmd
	stderr bytes.Buffer
	addr   string
}

// startProcess re-executes the test binary as the registry process with a
// minimal environment and waits for its bound address.
func startProcess(t *testing.T, args []string, addrFile string) *registryProcess {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p := &registryProcess{cmd: exec.Command(executable, args...)}
	p.cmd.Env = []string{registryProcessEnv + "=1"}
	p.cmd.Stderr = &p.stderr
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("start registry process: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	p.addr, err = WaitAddress(ctx, addrFile)
	if err != nil {
		_ = p.cmd.Process.Kill()
		_ = p.cmd.Wait()
		t.Fatalf("registry process did not publish its address: %v; stderr:\n%s", err, p.stderr.String())
	}
	return p
}

func TestRegistryRunsAsItsOwnProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("signals")
	}
	t.Parallel()
	signer := testSigner("process")
	_, args, addrFile := processFiles(t, signer)
	ctx := context.Background()
	connect := func(p *registryProcess) *Client {
		t.Helper()
		client, err := NewClient(ClientConfig{Addr: p.addr, Keys: testCapabilities(), Verifier: signer.Verifier()})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}

	first := startProcess(t, args, addrFile)
	client := connect(first)
	term, err := client.OpenTerm(ctx, openRequest(instA, "open-1", 0))
	if err != nil {
		t.Fatalf("open through the process: %v", err)
	}
	m := newModel(instA)
	e1 := m.next(term.Term, 1, "key-1")
	if _, err := client.AppendStop(ctx, appendRequest(instA, "append-1", ownerA, e1)); err != nil {
		t.Fatalf("append through the process: %v", err)
	}
	m.add(e1)
	// Crash: the committed term and entry must survive without a clean
	// shutdown.
	if err := first.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = first.cmd.Wait()
	_, err = client.ReadCurrent(ctx, instA)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("read from a killed registry: %v", err)
	}
	if err := os.Remove(addrFile); err != nil {
		t.Fatal(err)
	}

	// The registry restarts on a new port; the same client (as held by an
	// owner) follows it.
	second := startProcess(t, args, addrFile)
	if second.addr == first.addr {
		t.Logf("the restarted registry reused port %s", second.addr)
	}
	if err := client.SetAddr(second.addr); err != nil || client.Addr() != second.addr {
		t.Fatalf("set the restarted address %q: %v", client.Addr(), err)
	}
	if err := client.SetAddr("0.0.0.0:1"); err == nil {
		t.Fatalf("the client accepted a non-loopback address")
	}
	state, err := client.ReadCurrent(ctx, instA)
	if err != nil {
		t.Fatalf("read after the crash: %v", err)
	}
	if state.Current.Term != 1 || state.Current.Status != StatusOpen || !sameEntries(state.Entries, m.entries) {
		t.Fatalf("state after the crash %+v", state)
	}
	if replay, err := client.OpenTerm(ctx, openRequest(instA, "open-1", 0)); err != nil || replay != term {
		t.Fatalf("open replay after the crash %+v: %v", replay, err)
	}
	_, err = client.OpenTerm(ctx, openRequest(instA, "open-2", 0))
	wantErr(t, err, ErrTermOpen)

	if err := second.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := second.cmd.Wait(); err != nil {
		t.Fatalf("registry process exit after SIGTERM: %v; stderr:\n%s", err, second.stderr.String())
	}
	if _, err := os.Stat(addrFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a clean stop left the address file: %v", err)
	}
	if strings.Contains(second.stderr.String(), seedHex(signer)) {
		t.Fatalf("the registry process printed its signing key")
	}
}

func TestRunServesUntilItsContextEnds(t *testing.T) {
	t.Parallel()
	signer := testSigner("run")
	_, args, addrFile := processFiles(t, signer)
	// The env function supplies the registry identity and database path in
	// place of their flags.
	env := map[string]string{EnvRegistry: args[7], EnvDB: args[1]}
	flags := append(append([]string(nil), args[2:6]...), args[8:]...)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, flags, func(name string) string { return env[name] }, io.Discard) }()
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer waitCancel()
	addr, err := WaitAddress(waitCtx, addrFile)
	if err != nil {
		cancel()
		t.Fatalf("Run did not publish its address: %v (%v)", err, <-done)
	}
	client, err := NewClient(ClientConfig{Addr: addr, Keys: testCapabilities(), Verifier: signer.Verifier()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.OpenTerm(context.Background(), openRequest(instA, "open-1", 0)); err != nil {
		t.Fatalf("open through Run: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("Run did not stop")
	}
	if _, err := os.Stat(addrFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Run left the address file: %v", err)
	}
}

func TestRunRejectsIncompleteOrUnsafeConfiguration(t *testing.T) {
	t.Parallel()
	signer := testSigner("config")
	dir, args, _ := processFiles(t, signer)
	ctx := context.Background()
	if err := Run(ctx, nil, nil, io.Discard); !errors.Is(err, errUsage) {
		t.Fatalf("Run without flags: %v", err)
	}
	if err := Run(ctx, append(append([]string(nil), args...), "extra"), nil, io.Discard); !errors.Is(err, errUsage) {
		t.Fatalf("Run with an extra argument: %v", err)
	}
	if code := Main([]string{"-no-such-flag"}, nil); code != 2 {
		t.Fatalf("Main with a bad flag exited %d", code)
	}
	public := append([]string(nil), args...)
	public[3] = "0.0.0.0:0"
	if err := Run(ctx, public, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("Run on a wildcard address: %v", err)
	}
	loose := filepath.Join(dir, "loose.key")
	if err := os.WriteFile(loose, []byte(seedHex(signer)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	unsafe := append([]string(nil), args...)
	unsafe[9] = loose
	if err := Run(ctx, unsafe, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "group or others") {
		t.Fatalf("Run with a readable signing key: %v", err)
	}
}

func seedHex(signer Signer) string { return hex.EncodeToString(signer.Key.Seed()) }

func TestKeyFilesRoundTripAndStayPrivate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	signer := testSigner("files")
	keyFile := filepath.Join(dir, "signing.key")
	if err := WriteSigningKeyFile(keyFile, signer.Key); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(keyFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("signing key file mode %v: %v", info.Mode(), err)
	}
	key, err := LoadSigningKey(keyFile)
	if err != nil || !bytes.Equal(key, signer.Key) {
		t.Fatalf("signing key round trip: %v", err)
	}
	capabilityFile := filepath.Join(dir, "capabilities")
	if err := WriteCapabilityFile(capabilityFile, testCapabilities()); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCapabilities(capabilityFile)
	if err != nil || len(loaded) != 2 || !bytes.Equal(loaded[instA], capability(instA)) || !bytes.Equal(loaded[instB], capability(instB)) {
		t.Fatalf("capability round trip %v: %v", loaded, err)
	}

	secretHex := seedHex(signer)
	cases := map[string]struct {
		content string
		mode    os.FileMode
		load    func(string) error
	}{
		"readable signing key": {secretHex, 0o644, func(p string) error { _, err := LoadSigningKey(p); return err }},
		"short signing key":    {secretHex[:20], 0o600, func(p string) error { _, err := LoadSigningKey(p); return err }},
		"readable capabilities": {"inst-a " + secretHex + "\n", 0o640,
			func(p string) error { _, err := LoadCapabilities(p); return err }},
		"short capability": {"inst-a " + secretHex[:8] + "\n", 0o600,
			func(p string) error { _, err := LoadCapabilities(p); return err }},
		"repeated installation": {"inst-a " + secretHex + "\ninst-a " + secretHex + "\n", 0o600,
			func(p string) error { _, err := LoadCapabilities(p); return err }},
		"three fields": {"inst-a " + secretHex + " extra\n", 0o600,
			func(p string) error { _, err := LoadCapabilities(p); return err }},
		"no keys": {"# only a comment\n\n", 0o600,
			func(p string) error { _, err := LoadCapabilities(p); return err }},
	}
	for name, c := range cases {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		if err := os.WriteFile(path, []byte(c.content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, c.mode); err != nil {
			t.Fatal(err)
		}
		err := c.load(path)
		if err == nil {
			t.Fatalf("%s: loaded", name)
		}
		if strings.Contains(err.Error(), secretHex[:8]) {
			t.Fatalf("%s: the error discloses key material", name)
		}
	}
	commented := filepath.Join(dir, "commented")
	if err := os.WriteFile(commented, []byte("# fixture keys\n\ninst-b "+secretHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if loaded, err := LoadCapabilities(commented); err != nil || len(loaded) != 1 {
		t.Fatalf("commented capability file %v: %v", loaded, err)
	}
}
