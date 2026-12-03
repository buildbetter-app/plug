package v1host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The fixture talks to exactly one Docker daemon over its local socket.
// DOCKER_* variables are stripped from the child environment so a shell
// context or a remote host can never redirect these commands elsewhere.
const (
	dockerHost    = "unix:///var/run/docker.sock"
	dockerTimeout = 45 * time.Second
)

// ContainerNamePrefix starts the name of every container this package
// creates. Every Docker call below takes one exact container name and
// refuses any name outside this namespace, so a fixture can never act on
// the live ledger container or on a container another run owns.
const ContainerNamePrefix = "plug-swarm-"

// reservedLedgerPort is the loopback port of the live ledger PostgreSQL.
// A fixture mapped there is refused even though the name and label match.
const reservedLedgerPort = "55433"

// runLabelKey is the Docker label that ties a container to one test run.
const runLabelKey = "plug.test.run"

var (
	namePrefixPattern = regexp.MustCompile(`^plug-swarm-[a-z0-9][a-z0-9-]*-$`)
	ownedNamePattern  = regexp.MustCompile(`^plug-swarm-[a-z0-9][a-z0-9-]*-[0-9a-f]{24}$`)
	runLabelPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}$`)
	containerIDText   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// validNamePrefix checks a TestMain container prefix such as
// "plug-swarm-v1-vertical-": it must name a package inside the fixture
// namespace and end with a separator before the random suffix.
func validNamePrefix(prefix string) error {
	if !namePrefixPattern.MatchString(prefix) || len(prefix) > 64 {
		return fmt.Errorf("container name prefix %q must match %s", prefix, namePrefixPattern)
	}
	return nil
}

// validRunLabel checks the wrapper run label before it reaches Docker.
func validRunLabel(label string) error {
	if !runLabelPattern.MatchString(label) {
		return fmt.Errorf("run label must match %s", runLabelPattern)
	}
	return nil
}

// ownedName refuses any name this package could not have created.
func ownedName(name string) error {
	if !ownedNamePattern.MatchString(name) {
		return fmt.Errorf("refusing Docker action on %q: not a %s<package>-<nonce> fixture name", name, ContainerNamePrefix)
	}
	return nil
}

// dockerEnv drops every variable that could redirect the Docker client.
func dockerEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, entry := range environ {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH":
		default:
			out = append(out, entry)
		}
	}
	return out
}

func docker(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, dockerTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", append([]string{"--host=" + dockerHost}, args...)...)
	cmd.Env = dockerEnv(os.Environ())
	return cmd.CombinedOutput()
}

// dockerOutput trims Docker output for an error message. Docker output
// never carries the DSN: the fixture uses trust authentication and the
// container environment is never printed.
func dockerOutput(out []byte) string {
	text := strings.TrimSpace(string(out))
	if len(text) > 400 {
		text = text[:400] + "..."
	}
	return text
}

// runArgs is the complete `docker run` argument list for one fixture: a
// detached, auto-removed, labelled container whose port is published on
// loopback only.
func runArgs(name, label string) []string {
	return []string{
		"run", "-d", "--rm",
		"--label", runLabelKey + "=" + label,
		"--name", name,
		"-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=plug_test",
		"-p", "127.0.0.1::5432",
		PostgresImage,
	}
}

func dockerRun(ctx context.Context, name, label string) (string, error) {
	if err := ownedName(name); err != nil {
		return "", err
	}
	out, err := docker(ctx, runArgs(name, label)...)
	if err != nil {
		return "", fmt.Errorf("docker run %s: %v: %s", name, err, dockerOutput(out))
	}
	return parseContainerID(out)
}

// parseContainerID reads the full container ID that `docker run -d`
// prints last; image pull progress may precede it.
func parseContainerID(out []byte) (string, error) {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	id := strings.TrimSpace(lines[len(lines)-1])
	if !containerIDText.MatchString(id) {
		return "", errors.New("docker run did not report a full container ID")
	}
	return id, nil
}

// containerFacts is the filtered, non-secret identity Docker reports for
// one exact container name. The environment is never requested.
type containerFacts struct {
	ID, Name, RunLabel, Image string
	AutoRemove                bool
	IPs                       []string
}

// inspectFormat selects only identity fields, one per line.
const inspectFormat = "{{.Id}}\n{{.Name}}\n{{index .Config.Labels \"" + runLabelKey + "\"}}\n{{.Config.Image}}\n{{.HostConfig.AutoRemove}}\n{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}"

func dockerInspect(ctx context.Context, name string) (containerFacts, error) {
	if err := ownedName(name); err != nil {
		return containerFacts{}, err
	}
	out, err := docker(ctx, "container", "inspect", "--format", inspectFormat, name)
	if err != nil {
		return containerFacts{}, fmt.Errorf("docker container inspect %s: %v: %s", name, err, dockerOutput(out))
	}
	return parseInspect(out)
}

func parseInspect(out []byte) (containerFacts, error) {
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != 6 {
		return containerFacts{}, fmt.Errorf("unexpected container identity output (%d lines)", len(lines))
	}
	facts := containerFacts{
		ID:       strings.TrimSpace(lines[0]),
		Name:     strings.TrimPrefix(strings.TrimSpace(lines[1]), "/"),
		RunLabel: strings.TrimSpace(lines[2]),
		Image:    strings.TrimSpace(lines[3]),
		IPs:      strings.Fields(lines[5]),
	}
	switch strings.TrimSpace(lines[4]) {
	case "true":
		facts.AutoRemove = true
	case "false":
	default:
		return containerFacts{}, errors.New("unexpected auto-remove value in container identity")
	}
	return facts, nil
}

// verifyContainer identifies the fixture positively: the container behind
// the exact name must be the one `docker run` created, carry this run's
// label and the pinned image, and be auto-removed.
func verifyContainer(facts containerFacts, id, name, label string) error {
	var problems []string
	if facts.ID != id {
		problems = append(problems, "container ID differs from the started container")
	}
	if facts.Name != name {
		problems = append(problems, fmt.Sprintf("container name %q differs from %q", facts.Name, name))
	}
	if facts.RunLabel != label {
		problems = append(problems, "run label differs from "+RunLabelEnv)
	}
	if facts.Image != PostgresImage {
		problems = append(problems, fmt.Sprintf("image %q is not the pinned fixture image", facts.Image))
	}
	if !facts.AutoRemove {
		problems = append(problems, "container is not auto-removed")
	}
	if len(facts.IPs) == 0 {
		problems = append(problems, "container reports no network address")
	}
	if len(problems) != 0 {
		return fmt.Errorf("container %s is not this run's fixture: %s", name, strings.Join(problems, "; "))
	}
	return nil
}

func dockerPort(ctx context.Context, name string) (string, error) {
	if err := ownedName(name); err != nil {
		return "", err
	}
	out, err := docker(ctx, "port", name, "5432/tcp")
	if err != nil {
		return "", fmt.Errorf("docker port %s: %v: %s", name, err, dockerOutput(out))
	}
	return parseMappedAddress(out)
}

// parseMappedAddress accepts exactly one loopback IPv4 binding on an
// allocated port, and never the live ledger port.
func parseMappedAddress(out []byte) (string, error) {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 1 || lines[0] == "" {
		return "", fmt.Errorf("expected exactly one published address, got %d", len(lines))
	}
	address := strings.TrimSpace(lines[0])
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", fmt.Errorf("published address %q: %v", address, err)
	}
	if host != "127.0.0.1" {
		return "", fmt.Errorf("published address %q is not loopback 127.0.0.1", address)
	}
	if port == "" || port == "0" || strings.TrimLeft(port, "0123456789") != "" {
		return "", fmt.Errorf("published address %q has no allocated port", address)
	}
	if port == reservedLedgerPort {
		return "", fmt.Errorf("published address %q is the live ledger port %s; refusing it", address, reservedLedgerPort)
	}
	return address, nil
}

// dockerRemove force-removes one owned container with its volumes and then
// confirms that the exact name no longer resolves.
func dockerRemove(ctx context.Context, name string) error {
	if err := ownedName(name); err != nil {
		return err
	}
	out, rmErr := docker(ctx, "rm", "-f", "-v", name)
	gone, err := dockerGone(ctx, name)
	switch {
	case err != nil:
		return fmt.Errorf("confirm removal of %s: %v", name, err)
	case gone:
		return nil
	case rmErr != nil:
		return fmt.Errorf("docker rm %s: %v: %s", name, rmErr, dockerOutput(out))
	default:
		return fmt.Errorf("container %s is still present after docker rm", name)
	}
}

// dockerGone reports whether the exact name no longer resolves.
func dockerGone(ctx context.Context, name string) (bool, error) {
	if err := ownedName(name); err != nil {
		return false, err
	}
	out, err := docker(ctx, "container", "inspect", "--format", "{{.Id}}", name)
	if err == nil {
		return false, nil
	}
	if bytes.Contains(bytes.ToLower(out), []byte("no such container")) || bytes.Contains(bytes.ToLower(out), []byte("no such object")) {
		return true, nil
	}
	return false, fmt.Errorf("docker container inspect %s: %v: %s", name, err, dockerOutput(out))
}

// reaperScript removes one owned container by exact name once the given
// process has ended (or after a three-hour cap), and notes a removal in the
// given log. It backs up TestMain's own cleanup for the cases that skip it:
// a panicking test, a SIGKILL, or a crash. RunWithPostgres starts it before
// `docker run`, so it also covers a process that dies while the container
// starts. A `docker run` the process started can still create the container
// after the process ended, so the exact name is checked $4 times, $5
// seconds apart, until it is removed. `docker rm -f` also succeeds for a
// missing name, so the exact name must resolve before a removal is noted.
const reaperScript = `pid=$1 name=$2 log=$3 checks=$4 every=$5 n=0 k=0
while kill -0 "$pid" 2>/dev/null && [ "$n" -lt 5400 ]; do sleep 2; n=$((n+1)); done
while [ "$k" -lt "$checks" ]; do
  if docker --host=` + dockerHost + ` container inspect --format '{{.Id}}' "$name" >/dev/null 2>&1 &&
    docker --host=` + dockerHost + ` rm -f -v "$name" >/dev/null 2>&1; then
    printf '%s removed %s after process %s ended\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$name" "$pid" >>"$log"
    exit 0
  fi
  k=$((k+1))
  if [ "$k" -lt "$checks" ]; then sleep "$every"; fi
done`

// reaperWindow is how often, and how far apart, the reaper checks the exact
// name once the process has ended.
type reaperWindow struct {
	checks int
	every  time.Duration
}

// defaultReaperWindow checks for about a minute after the process ended: a
// `docker run` that outlived the process has created its container by then.
func defaultReaperWindow() reaperWindow { return reaperWindow{checks: 12, every: 5 * time.Second} }

// startReaper starts the reaper for one owned container in its own session,
// so an interrupt of the test's process group does not end it. It inherits
// no output stream, so it never holds a go test pipe open.
func startReaper(pid int, name, logPath string, w reaperWindow) (*os.Process, error) {
	if err := ownedName(name); err != nil {
		return nil, err
	}
	if w.checks < 1 || w.every < 0 || w.every%time.Second != 0 {
		return nil, fmt.Errorf("v1host: invalid reaper window %d checks every %s", w.checks, w.every)
	}
	cmd := exec.Command("/bin/sh", "-c", reaperScript, "v1host-reaper", strconv.Itoa(pid), name, logPath,
		strconv.Itoa(w.checks), strconv.Itoa(int(w.every/time.Second)))
	cmd.Env = dockerEnv(os.Environ())
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd.Process, nil
}

// stopReaper ends a reaper whose container TestMain already removed.
func stopReaper(p *os.Process) {
	if p == nil {
		return
	}
	_ = p.Kill()
	_, _ = p.Wait()
}
