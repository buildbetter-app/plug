package v1host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Tests of the fixture's start window and of the reaper, against a fake
// Docker CLI. The fake never reaches a daemon and no container is started:
// the PATH of the code under test holds only the fake, sleep and date.

// fakeDockerID is the container ID the fake reports.
const fakeDockerID = "fafafafafafafafafafafafafafafafafafafafafafafafafafafafafafafafa"

// fakeDockerScript logs each call (with its parent process ID, so the
// reaper's calls are told from the test process's) and keeps the state of
// at most one fake container in @STATE@. At `docker run` it copies the
// fixture evidence file and the test process's stdout as they are then, so
// the test can check what was recorded before the container existed. A
// name in @STATE@/late appears at its second ID inspection, as a container
// whose `docker run` outlived the process that started it.
const fakeDockerScript = `#!/bin/sh
state='@STATE@'
{
	printf '%s ppid=%s' "$$" "$PPID"
	for a in "$@"; do
		case "$a" in
		*'
'*) printf ' <format>' ;;
		*) printf ' %s' "$a" ;;
		esac
	done
	printf '\n'
} >>"$state/calls.log"
if [ "$1" != "--host=unix:///var/run/docker.sock" ]; then
	echo "fake docker: unexpected daemon $1" >&2
	exit 2
fi
shift
present() {
	[ -f "$state/present" ] && read -r n <"$state/present" && [ "$n" = "$1" ]
}
copy() {
	[ -f "$1" ] || return 0
	while IFS= read -r line || [ -n "$line" ]; do printf '%s\n' "$line"; done <"$1" >"$2"
}
case "$1" in
run)
	name='' label=''
	while [ $# -gt 0 ]; do
		case "$1" in
		--name) name=$2; shift ;;
		--label) label=${2#plug.test.run=}; shift ;;
		esac
		shift
	done
	copy "@OUTPUTS@/postgres-$name.json" "$state/evidence-at-run.json"
	copy '@STDOUT@' "$state/stdout-at-run.txt"
	printf '%s\n' "$label" >"$state/label"
	printf '%s\n' "$name" >"$state/present"
	echo @ID@
	;;
container)
	format=$4 name=$5
	if [ "$format" = '{{.Id}}' ]; then
		k=0
		if [ -f "$state/id-inspections" ]; then read -r k <"$state/id-inspections"; fi
		k=$((k+1))
		printf '%s\n' "$k" >"$state/id-inspections"
		if [ "$k" -ge 2 ] && [ -f "$state/late" ] && read -r late <"$state/late" && [ "$late" = "$name" ]; then
			printf '%s\n' "$name" >"$state/present"
			: >"$state/late"
		fi
	fi
	if ! present "$name"; then
		echo "Error response from daemon: No such container: $name" >&2
		exit 1
	fi
	if [ "$format" = '{{.Id}}' ]; then
		echo @ID@
	else
		label=''
		if [ -f "$state/label" ]; then read -r label <"$state/label"; fi
		printf '%s\n/%s\n%s\n%s\ntrue\n172.31.255.7 \n' @ID@ "$name" "$label" '@IMAGE@'
	fi
	;;
port)
	if ! present "$2"; then
		echo "Error response from daemon: No such container: $2" >&2
		exit 1
	fi
	echo 127.0.0.1:@PORT@
	;;
rm)
	name=$4
	if present "$name"; then
		: >"$state/present"
		printf '%s\n' "$name" >>"$state/removed.log"
	fi
	;;
*)
	echo "fake docker: unexpected command $1" >&2
	exit 2
	;;
esac
`

// fakeDocker is one fake Docker CLI: path is the PATH to give the code
// under test, state its state directory.
type fakeDocker struct {
	path, state string
}

// fakeCall is one logged call of the fake: the caller's parent process ID
// and the arguments after --host.
type fakeCall struct {
	ppid int
	args []string
}

// newFakeDocker writes the fake into a fresh directory with symbolic links
// to the real sleep and date, which the reaper uses. outputs and stdout are
// copied at `docker run` (either may be empty); port is what `docker port`
// reports.
func newFakeDocker(t *testing.T, outputs, stdout string, port int) *fakeDocker {
	t.Helper()
	root := t.TempDir()
	f := &fakeDocker{path: filepath.Join(root, "bin"), state: filepath.Join(root, "state")}
	for _, dir := range []string{f.path, f.state} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"sleep", "date"} {
		real, err := exec.LookPath(tool)
		if err != nil {
			t.Fatalf("the reaper needs %s: %v", tool, err)
		}
		if err := os.Symlink(real, filepath.Join(f.path, tool)); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{f.state, outputs, stdout} {
		if strings.ContainsAny(p, "'\n") {
			t.Fatalf("path %q cannot be quoted for the fake", p)
		}
	}
	script := strings.NewReplacer("@STATE@", f.state, "@OUTPUTS@", outputs, "@STDOUT@", stdout,
		"@ID@", fakeDockerID, "@IMAGE@", PostgresImage, "@PORT@", strconv.Itoa(port)).Replace(fakeDockerScript)
	if err := os.WriteFile(filepath.Join(f.path, "docker"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return f
}

// calls returns the logged calls, in order.
func (f *fakeDocker) calls(t *testing.T) []fakeCall {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.state, "calls.log"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []fakeCall
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || !strings.HasPrefix(fields[1], "ppid=") || fields[2] != "--host=unix:///var/run/docker.sock" {
			t.Fatalf("unexpected fake docker call line %q", line)
		}
		ppid, err := strconv.Atoi(strings.TrimPrefix(fields[1], "ppid="))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fakeCall{ppid: ppid, args: fields[3:]})
	}
	return out
}

// present reports whether the fake container exists.
func (f *fakeDocker) present(t *testing.T) bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.state, "present"))
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data)) != ""
}

// idInspection is the reaper's and dockerGone's existence check of name.
func idInspection(name string) []string {
	return []string{"container", "inspect", "--format", "{{.Id}}", name}
}

// waitExit waits for p to exit and returns its state.
func waitExit(t *testing.T, p *os.Process, limit time.Duration) *os.ProcessState {
	t.Helper()
	exited := make(chan *os.ProcessState, 1)
	go func() {
		state, _ := p.Wait()
		exited <- state
	}()
	select {
	case state := <-exited:
		return state
	case <-time.After(limit):
		_ = p.Kill()
		t.Fatalf("process %d did not exit within %s", p.Pid, limit)
		return nil
	}
}

// endedPID returns the process ID of a process that has ended.
func endedPID(t *testing.T) int {
	t.Helper()
	ended := exec.Command("/bin/true")
	if err := ended.Run(); err != nil {
		t.Fatal(err)
	}
	return ended.ProcessState.Pid()
}

func TestReaperFollowsTheProcess(t *testing.T) {
	name := "plug-swarm-v1host-unit-" + nonce()

	// A name that never resolves: every check finds nothing, so nothing is
	// removed or logged.
	never := newFakeDocker(t, "", "", 0)
	t.Setenv("PATH", never.path)
	logPath := filepath.Join(t.TempDir(), "reaper.log")
	reaper, err := startReaper(endedPID(t), name, logPath, reaperWindow{checks: 3, every: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if state := waitExit(t, reaper, time.Minute); !state.Success() {
		t.Fatalf("reaper exit: %v", state)
	}
	if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the reaper logged a removal of a container that never existed: %v", err)
	}
	calls := never.calls(t)
	if len(calls) != 3 {
		t.Fatalf("the reaper made %d calls, want 3 checks: %v", len(calls), calls)
	}
	for _, c := range calls {
		if !slices.Equal(c.args, idInspection(name)) || c.ppid != reaper.Pid {
			t.Fatalf("reaper call %+v, want an exact-name check from the reaper", c)
		}
	}

	// A container created after the process ended, by a docker run that
	// outlived it: the second check finds it, removes it by exact name,
	// notes the removal and stops checking.
	late := newFakeDocker(t, "", "", 0)
	if err := os.WriteFile(filepath.Join(late.state, "late"), []byte(name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", late.path)
	pid := endedPID(t)
	reaper, err = startReaper(pid, name, logPath, reaperWindow{checks: 5, every: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if state := waitExit(t, reaper, time.Minute); !state.Success() {
		t.Fatalf("reaper exit: %v", state)
	}
	got := late.calls(t)
	want := [][]string{idInspection(name), idInspection(name), {"rm", "-f", "-v", name}}
	if len(got) != len(want) {
		t.Fatalf("the reaper made calls %v, want %v", got, want)
	}
	for i := range want {
		if !slices.Equal(got[i].args, want[i]) || got[i].ppid != reaper.Pid {
			t.Fatalf("reaper call %d: %+v, want %v from the reaper", i, got[i], want[i])
		}
	}
	if late.present(t) {
		t.Fatal("the late container is still present")
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("the reaper did not note the removal: %v", err)
	}
	if lines := strings.Split(strings.TrimSpace(string(logged)), "\n"); len(lines) != 1 || !strings.HasSuffix(lines[0], " removed "+name+" after process "+strconv.Itoa(pid)+" ended") {
		t.Fatalf("reaper log %q", logged)
	}

	// A reaper of a live process waits; stopReaper ends it.
	alive, err := startReaper(os.Getpid(), name, logPath, defaultReaperWindow())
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
	if _, err := startReaper(os.Getpid(), "plug-ledger-pg17", logPath, defaultReaperWindow()); err == nil {
		t.Fatal("a reaper started for a container outside the fixture namespace")
	}
	for _, w := range []reaperWindow{{checks: 0, every: time.Second}, {checks: 1, every: -time.Second}, {checks: 2, every: 1500 * time.Millisecond}} {
		if _, err := startReaper(os.Getpid(), name, logPath, w); err == nil {
			t.Fatalf("reaper window %+v accepted", w)
		}
	}
}

const runWithPostgresChildEnv = "V1HOST_RUN_WITH_POSTGRES_CHILD"

// TestRunWithPostgresChild is the body of TestRunWithPostgresGuardsTheStart's
// child process: runWithPostgres against the fake Docker CLI, with a reaper
// that checks once. The parent ends it with SIGTERM during the start.
// Without the child variable it returns at once.
func TestRunWithPostgresChild(t *testing.T) {
	if os.Getenv(runWithPostgresChildEnv) != "1" {
		return
	}
	code := runWithPostgres(func() int { return 0 }, "plug-swarm-v1host-unit-", reaperWindow{checks: 1})
	fmt.Printf("v1host-unit: runWithPostgres returned %d; no signal ended the start\n", code)
	os.Exit(3)
}

var startingLine = regexp.MustCompile(`(?m)^v1host: starting disposable PostgreSQL container (plug-swarm-v1host-unit-[0-9a-f]{24}), run label (\S+); fixture evidence (\S+)$`)

// TestRunWithPostgresGuardsTheStart runs runWithPostgres in a child process
// against the fake Docker CLI and sends SIGTERM while the fixture waits for
// PostgreSQL to accept connections: the container exists and the start has
// not finished. It checks that:
//   - the exact name and run label were in the evidence file and on stdout
//     when `docker run` was called;
//   - the signal guard removed the container by that exact name, wrote the
//     final evidence (removed, interrupted) and exited 1;
//   - every Docker call of the child named exactly that container;
//   - the reaper checked the exact name once the child had ended.
func TestRunWithPostgresGuardsTheStart(t *testing.T) {
	root := t.TempDir()
	outputs := filepath.Join(root, "outputs")
	stdoutPath := filepath.Join(root, "child.stdout")
	label := "local-v1host-unit-start-guard"

	// The fixture address accepts and drops connections, so readiness fails
	// until the signal: the start is held inside identification.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pinged := make(chan struct{}, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
			select {
			case pinged <- struct{}{}:
			default:
			}
		}
	}()
	fake := newFakeDocker(t, outputs, stdoutPath, ln.Addr().(*net.TCPAddr).Port)

	stdout, err := os.Create(stdoutPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	var stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRunWithPostgresChild$", "-test.count=1", "-test.timeout=2m")
	cmd.Env = append(os.Environ(), "PATH="+fake.path, runWithPostgresChildEnv+"=1", RunLabelEnv+"="+label, OutputsEnv+"="+outputs)
	cmd.Stdout, cmd.Stderr = stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	child := cmd.Process.Pid
	select {
	case <-pinged:
	case <-time.After(time.Minute):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("the child never reached the fixture address\nstderr:\n%s", stderr.String())
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	out, readErr := os.ReadFile(stdoutPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("child process: %v, want exit status 1 from the signal guard\nstdout:\n%s\nstderr:\n%s", err, out, stderr.String())
	}

	// The exact name was recorded before docker run.
	m := startingLine.FindSubmatch(out)
	if m == nil || string(m[2]) != label {
		t.Fatalf("no starting line with the run label on stdout:\n%s", out)
	}
	name := string(m[1])
	evidencePath := filepath.Join(outputs, "postgres-"+name+".json")
	if string(m[3]) != evidencePath {
		t.Fatalf("the starting line names evidence %s, want %s", m[3], evidencePath)
	}
	atRun, err := os.ReadFile(filepath.Join(fake.state, "stdout-at-run.txt"))
	if err != nil || !bytes.Contains(atRun, m[0]) {
		t.Fatalf("stdout did not hold the starting line when docker run was called (%v):\n%s", err, atRun)
	}
	readEvidence := func(path string) PostgresEvidence {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("evidence %s: %v", filepath.Base(path), err)
		}
		var e PostgresEvidence
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			t.Fatalf("evidence %s: %v", filepath.Base(path), err)
		}
		return e
	}
	before := readEvidence(filepath.Join(fake.state, "evidence-at-run.json"))
	if before.ContainerName != name || before.RunLabel != label || before.Image != PostgresImage || before.StartedUTC == "" ||
		before.Removed || before.ContainerID != "" || before.Address != "" || before.Interrupted != "" {
		t.Fatalf("evidence when docker run was called: %+v", before)
	}

	// The guard removed the container by its exact name and wrote the final
	// evidence.
	after := readEvidence(evidencePath)
	if after.ContainerName != name || !after.Removed || after.RemovedUTC == "" || after.RemoveError != "" ||
		after.Interrupted != "signal "+syscall.SIGTERM.String() || after.ContainerID != fakeDockerID || after.Address != ln.Addr().String() || after.Version != "" {
		t.Fatalf("final evidence: %+v", after)
	}
	if fake.present(t) {
		t.Fatal("the fake container is still present")
	}
	if !strings.Contains(stderr.String(), syscall.SIGTERM.String()+" received; removing the PostgreSQL fixture "+name+" by exact name") ||
		!bytes.Contains(out, []byte("v1host: disposable PostgreSQL container "+name+" removed=true")) {
		t.Fatalf("the guard did not report the removal\nstdout:\n%s\nstderr:\n%s", out, stderr.String())
	}
	if bytes.Contains(out, []byte("no signal ended the start")) || bytes.Contains(out, []byte("(id ")) {
		t.Fatalf("the start finished before the signal:\n%s", out)
	}

	// Every Docker call of the child named exactly the recorded container.
	var childCalls [][]string
	for _, c := range fake.calls(t) {
		if c.ppid == child {
			childCalls = append(childCalls, c.args)
		}
	}
	want := [][]string{
		{"run", "-d", "--rm", "--label", runLabelKey + "=" + label, "--name", name, "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=plug_test", "-p", "127.0.0.1::5432", PostgresImage},
		{"container", "inspect", "--format", "<format>", name},
		{"port", name, "5432/tcp"},
		{"rm", "-f", "-v", name},
		idInspection(name),
	}
	if len(childCalls) != len(want) {
		t.Fatalf("child docker calls %v, want %v", childCalls, want)
	}
	for i := range want {
		if !slices.Equal(childCalls[i], want[i]) {
			t.Fatalf("child docker call %d: %v, want %v", i, childCalls[i], want[i])
		}
	}

	// The reaper, started before the container, checks the exact name once
	// the child has ended (its one check finds nothing left to remove).
	deadline := time.Now().Add(30 * time.Second)
	for {
		var reaperCalls []fakeCall
		for _, c := range fake.calls(t) {
			if c.ppid != child {
				reaperCalls = append(reaperCalls, c)
			}
		}
		if len(reaperCalls) == 1 && slices.Equal(reaperCalls[0].args, idInspection(name)) {
			break
		}
		if len(reaperCalls) > 1 || (len(reaperCalls) == 1 && !slices.Equal(reaperCalls[0].args, idInspection(name))) {
			t.Fatalf("unexpected reaper calls %+v", reaperCalls)
		}
		if time.Now().After(deadline) {
			t.Fatal("the reaper never checked the exact name after the child ended")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(outputs, "postgres-"+name+".reaper.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the reaper noted a removal although the guard had removed the container: %v", err)
	}
	entries, err := os.ReadDir(outputs)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{"postgres-" + name + ".json"}) {
		t.Fatalf("outputs hold %v, want only the fixture evidence", names)
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		if line := scanner.Text(); strings.Contains(line, "postgres://") {
			t.Fatalf("stdout carries a connection URL: %q", line)
		}
	}
}
