package v1host

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Unit tests of the fixture's pure logic. No container is started here;
// the live fixture is exercised by internal/integration/v1vertical.

func TestParseMappedAddress(t *testing.T) {
	if got, err := parseMappedAddress([]byte("127.0.0.1:32768\n")); err != nil || got != "127.0.0.1:32768" {
		t.Fatalf("loopback address: %q %v", got, err)
	}
	for _, out := range []string{
		"127.0.0.1:55433\n",                  // the live ledger port
		"0.0.0.0:32768\n",                    // not loopback
		"[::1]:32768\n",                      // loopback, but not the IPv4 binding requested
		"127.0.0.2:32768\n",                  // not the loopback address requested
		"127.0.0.1:32768\n[::]:32768\n",      // an extra binding
		"",                                   // nothing published
		"127.0.0.1:\n",                       // no port
		"127.0.0.1:0\n",                      // unallocated
		"127.0.0.1:5432x\n",                  // not a port
		"Error: No public port '5432/tcp'\n", // not an address
	} {
		if got, err := parseMappedAddress([]byte(out)); err == nil {
			t.Fatalf("accepted %q as %q", out, got)
		}
	}
	if _, err := parseMappedAddress([]byte("127.0.0.1:55433")); err == nil || !strings.Contains(err.Error(), "live ledger port") {
		t.Fatalf("the live ledger port refusal is not explicit: %v", err)
	}
}

func TestParseContainerID(t *testing.T) {
	id := strings.Repeat("0123456789abcdef", 4)
	for _, out := range []string{id + "\n", "Unable to find image locally\nPulling fs layer\n" + id + "\n"} {
		if got, err := parseContainerID([]byte(out)); err != nil || got != id {
			t.Fatalf("container ID from %q: %q %v", out, got, err)
		}
	}
	for _, out := range []string{"", "0123456789ab\n", strings.ToUpper(id) + "\n", id + "\nwarning\n"} {
		if got, err := parseContainerID([]byte(out)); err == nil {
			t.Fatalf("accepted %q as %q", out, got)
		}
	}
}

func TestVerifyContainerIdentifiesPositively(t *testing.T) {
	id := strings.Repeat("ab", 32)
	name := "plug-swarm-v1-vertical-" + strings.Repeat("0a", 12)
	label := "local-v1-integ-20261202T000000Z"
	out := id + "\n/" + name + "\n" + label + "\n" + PostgresImage + "\ntrue\n172.17.0.4 \n"
	facts, err := parseInspect([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyContainer(facts, id, name, label); err != nil {
		t.Fatalf("matching container refused: %v", err)
	}
	if !slices.Equal(facts.IPs, []string{"172.17.0.4"}) || !facts.AutoRemove || facts.Name != name {
		t.Fatalf("parsed facts: %+v", facts)
	}
	for _, c := range []struct {
		name string
		edit func(*containerFacts)
		want string
	}{
		{"other id", func(f *containerFacts) { f.ID = strings.Repeat("cd", 32) }, "container ID"},
		{"other name", func(f *containerFacts) { f.Name = "plug-ledger-pg17" }, "container name"},
		{"other label", func(f *containerFacts) { f.RunLabel = "someone-else" }, "run label"},
		{"no label", func(f *containerFacts) { f.RunLabel = "<no value>" }, "run label"},
		{"other image", func(f *containerFacts) { f.Image = "postgres:17" }, "pinned fixture image"},
		{"kept after stop", func(f *containerFacts) { f.AutoRemove = false }, "auto-removed"},
		{"no network", func(f *containerFacts) { f.IPs = nil }, "network address"},
	} {
		f := facts
		c.edit(&f)
		if err := verifyContainer(f, id, name, label); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	for _, bad := range []string{"", id + "\n/" + name + "\n", id + "\n/" + name + "\n" + label + "\n" + PostgresImage + "\nmaybe\n\n"} {
		if _, err := parseInspect([]byte(bad)); err == nil {
			t.Fatalf("parsed malformed identity %q", bad)
		}
	}
}

func TestContainerNamesStayInTheFixtureNamespace(t *testing.T) {
	for _, prefix := range []string{"plug-swarm-v1-vertical-", "plug-swarm-v1-typed-scope-"} {
		if err := validNamePrefix(prefix); err != nil {
			t.Fatalf("prefix %q refused: %v", prefix, err)
		}
		if err := ownedName(prefix + nonce()); err != nil {
			t.Fatalf("owned name refused: %v", err)
		}
	}
	for _, prefix := range []string{"", "plug-swarm-", "plug-ledger-", "plug-swarm-v1-vertical", "plug-swarm-V1-", "plug-swarm-v1 vertical-", "other-v1-vertical-"} {
		if err := validNamePrefix(prefix); err == nil {
			t.Fatalf("prefix %q accepted", prefix)
		}
	}
	for _, name := range []string{"plug-ledger-pg17", "plug-swarm-v1-vertical-", "plug-swarm-v1-vertical-xyz", "plug-swarm-v1-vertical-" + strings.Repeat("0", 23), "/plug-swarm-v1-vertical-" + strings.Repeat("0", 24)} {
		if err := ownedName(name); err == nil {
			t.Fatalf("name %q accepted for a Docker action", name)
		}
	}
	for _, label := range []string{"local-v1-integ-20261202T201252Z", "local-v1-integ-plan-20261202T201252123456789-4242"} {
		if err := validRunLabel(label); err != nil {
			t.Fatalf("label %q refused: %v", label, err)
		}
	}
	for _, label := range []string{"", "two words", "line\nbreak", "-leading"} {
		if err := validRunLabel(label); err == nil {
			t.Fatalf("label %q accepted", label)
		}
	}
}

func TestDockerInvocationIsPositive(t *testing.T) {
	name := "plug-swarm-v1-vertical-" + nonce()
	args := runArgs(name, "run-label")
	joined := strings.Join(args, " ")
	for _, want := range []string{"run -d --rm", "--label plug.test.run=run-label", "--name " + name, "-p 127.0.0.1::5432"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("docker run lacks %q: %s", want, joined)
		}
	}
	if args[len(args)-1] != PostgresImage {
		t.Fatalf("docker run does not end with the pinned image: %s", joined)
	}
	for _, forbidden := range []string{"--filter", "ps", "exec", "stop", "--network=host"} {
		if slices.Contains(args, forbidden) {
			t.Fatalf("docker run uses %q", forbidden)
		}
	}
	env := dockerEnv([]string{"PATH=/bin", "DOCKER_HOST=tcp://elsewhere:2375", "DOCKER_CONTEXT=remote", "DOCKER_TLS=1", "DOCKER_TLS_VERIFY=1", "DOCKER_CERT_PATH=/x", "HOME=/home/x"})
	if !slices.Equal(env, []string{"PATH=/bin", "HOME=/home/x"}) {
		t.Fatalf("docker environment: %v", env)
	}
}

func TestRunPreconditions(t *testing.T) {
	outputs := filepath.Join(t.TempDir(), "outputs")
	t.Setenv(RunLabelEnv, "")
	t.Setenv(OutputsEnv, outputs)
	if _, _, err := runPreconditions("plug-swarm-v1-vertical-"); err == nil || !strings.Contains(err.Error(), RunLabelEnv) || !strings.Contains(err.Error(), "no container was started") {
		t.Fatalf("missing label: %v", err)
	}
	t.Setenv(RunLabelEnv, "bad label")
	if _, _, err := runPreconditions("plug-swarm-v1-vertical-"); err == nil {
		t.Fatal("invalid label accepted")
	}
	t.Setenv(RunLabelEnv, "local-v1-integ-unit")
	t.Setenv(OutputsEnv, "relative/outputs")
	if _, _, err := runPreconditions("plug-swarm-v1-vertical-"); err == nil || !strings.Contains(err.Error(), OutputsEnv) {
		t.Fatalf("relative outputs directory: %v", err)
	}
	t.Setenv(OutputsEnv, outputs)
	if _, _, err := runPreconditions("plug-ledger-"); err == nil {
		t.Fatal("prefix outside the fixture namespace accepted")
	}
	label, dir, err := runPreconditions("plug-swarm-v1-vertical-")
	if err != nil || label != "local-v1-integ-unit" || dir != outputs {
		t.Fatalf("valid preconditions: %q %q %v", label, dir, err)
	}
	if info, err := os.Stat(outputs); err != nil || !info.IsDir() {
		t.Fatalf("outputs directory not created: %v", err)
	}
}

func TestDSNsStayOutOfMessages(t *testing.T) {
	admin := "postgres://postgres@127.0.0.1:32768/plug_test?sslmode=disable&application_name=v1host-admin"
	pg := &Postgres{identity: PostgresIdentity{ContainerName: "plug-swarm-v1-vertical-" + strings.Repeat("0", 24), Address: "127.0.0.1:32768"}, adminDSN: admin}
	e := Engine{Name: EnginePostgres, SQLDriver: "pgx", Location: "v1host_unit", dsn: "postgres://postgres@127.0.0.1:32768/v1host_unit?sslmode=disable", pg: pg}
	readback, err := e.readbackDSN()
	if err != nil || !strings.Contains(readback, "default_transaction_read_only=on") {
		t.Fatalf("PostgreSQL readback DSN is not read-only: %v", err)
	}
	secrets := e.Secrets()
	if len(secrets) != 3 {
		t.Fatalf("want the store, readback and admin DSNs, got %d secrets", len(secrets))
	}
	holder := struct {
		E  Engine
		P  *Postgres
		Es []Engine
	}{e, pg, []Engine{e}}
	for _, text := range []string{
		fmt.Sprint(e), fmt.Sprintf("%v %+v %#v %s", e, e, e, e),
		fmt.Sprintf("%v %+v %#v %s", pg, pg, pg, pg),
		fmt.Sprintf("%v %+v", holder, holder),
	} {
		for _, s := range secrets {
			if strings.Contains(text, string(s)) {
				t.Fatalf("formatted value leaks a DSN: %s", text)
			}
		}
		if strings.Contains(text, "postgres://") {
			t.Fatalf("formatted value leaks a connection URL: %s", text)
		}
	}
	cause := errors.New("dial " + e.dsn + " via " + admin + " and postgresql://other@host/db failed")
	scrubbed := e.scrub(cause)
	if strings.Contains(scrubbed.Error(), "postgres") && strings.Contains(scrubbed.Error(), "://") {
		t.Fatalf("scrubbed error still carries a URL: %s", scrubbed)
	}
	if !errors.Is(scrubbed, cause) {
		t.Fatal("scrubbing broke errors.Is")
	}
	if e.scrub(nil) != nil || scrubError(nil) != nil {
		t.Fatal("scrubbing a nil error produced an error")
	}
	evidence := pg.Evidence()
	if evidence.Removed || evidence.ContainerName != pg.identity.ContainerName {
		t.Fatalf("evidence of an unremoved fixture: %+v", evidence)
	}
}

func TestRequireFixtureIsMandatory(t *testing.T) {
	requireOneFatal(t, "no fixture", capture(t, func(tb testing.TB) { requireFixture(tb, nil) }), "PostgreSQL is mandatory")
	pg := &Postgres{}
	requireNoFatal(t, "fixture", capture(t, func(tb testing.TB) {
		if requireFixture(tb, pg) != pg {
			tb.Fatalf("wrong fixture")
		}
	}))
}

func TestReaperFollowsTheProcess(t *testing.T) {
	// The name is owned but never created, so the reaper's exact-name
	// removal finds nothing and must not log a removal.
	name := "plug-swarm-v1host-unit-" + nonce()
	logPath := filepath.Join(t.TempDir(), "reaper.log")
	ended := exec.Command("/bin/true")
	if err := ended.Run(); err != nil {
		t.Fatal(err)
	}
	reaper, err := startReaper(ended.ProcessState.Pid(), name, logPath)
	if err != nil {
		t.Fatal(err)
	}
	exited := make(chan *os.ProcessState, 1)
	go func() {
		state, _ := reaper.Wait()
		exited <- state
	}()
	select {
	case state := <-exited:
		if state == nil || !state.Success() {
			t.Fatalf("reaper exit: %v", state)
		}
	case <-time.After(time.Minute):
		_ = reaper.Kill()
		t.Fatal("the reaper did not exit after its process ended")
	}
	if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the reaper logged a removal of a container that never existed: %v", err)
	}

	alive, err := startReaper(os.Getpid(), name, logPath)
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() {
		stopReaper(alive)
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(30 * time.Second):
		t.Fatal("stopReaper did not end a reaper of a live process")
	}
	if _, err := startReaper(os.Getpid(), "plug-ledger-pg17", logPath); err == nil {
		t.Fatal("a reaper started for a container outside the fixture namespace")
	}
}
