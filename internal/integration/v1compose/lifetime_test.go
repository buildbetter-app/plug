package v1compose_test

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Child process lifetime. A go test timeout panic ends the test binary
// without running t.Cleanup, deferred calls or the rest of TestMain, so the
// registry children and the disposable PostgreSQL container need guards that
// do not depend on this process exiting cleanly.
const (
	// parentPIDEnv carries the test process ID to a registry child.
	parentPIDEnv = "PLUG_V1COMPOSE_PARENT_PID"
	// reaperEnv, reapContainerEnv and reapLabelEnv select the reaper mode of
	// the re-executed test binary and name the one container it may remove.
	reaperEnv        = "PLUG_V1COMPOSE_REAPER"
	reapContainerEnv = "PLUG_V1COMPOSE_REAP_CONTAINER"
	reapLabelEnv     = "PLUG_V1COMPOSE_REAP_LABEL"
	containerPrefix  = "plug-swarm-v1compose-"
)

// exitWithParent ends a registry child once the test process that started it
// is gone: the child is reparented, so its parent process ID changes.
func exitWithParent() {
	parent := os.Getppid()
	if want, err := strconv.Atoi(os.Getenv(parentPIDEnv)); err != nil || want != parent {
		fmt.Fprintln(os.Stderr, "registry child: the starting test process is already gone")
		os.Exit(3)
	}
	go func() {
		for {
			time.Sleep(200 * time.Millisecond)
			if os.Getppid() != parent {
				fmt.Fprintln(os.Stderr, "registry child: the test process ended; exiting")
				os.Exit(3)
			}
		}
	}()
}

// startReaper starts the container reaper: the re-executed test binary
// blocks on a pipe that only this process holds open. When this process
// ends for any reason, or stop closes the pipe, the reaper removes the
// container if it still exists and carries this run's label. stop closes
// the pipe and waits for the reaper.
func startReaper(name, label string) (stop func(), err error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	read, write, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	logPath := os.DevNull
	if dir := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR"); dir != "" {
		logPath = filepath.Join(dir, "v1compose-reaper.log")
	}
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		_ = read.Close()
		_ = write.Close()
		return nil, err
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), reaperEnv+"=1", reapContainerEnv+"="+name, reapLabelEnv+"="+label)
	// The reaper logs to a file, never to this process's output pipes, which
	// close when this process dies. Its own process group keeps a terminal
	// interrupt aimed at the test from killing it before it cleans up.
	cmd.Stdin, cmd.Stdout, cmd.Stderr = read, log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	err = cmd.Start()
	_ = read.Close()
	_ = log.Close()
	if err != nil {
		_ = write.Close()
		return nil, err
	}
	return func() {
		_ = write.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Minute):
			_ = cmd.Process.Kill()
			<-done
		}
	}, nil
}

// runReaper is the reaper mode. It removes exactly the named container, and
// only after the test process is gone and the container's run label matches.
func runReaper() int {
	name, label := os.Getenv(reapContainerEnv), os.Getenv(reapLabelEnv)
	if !strings.HasPrefix(name, containerPrefix) || label == "" {
		fmt.Println("reaper: refusing an unattributable container")
		return 2
	}
	// EOF: the test process closed the pipe or ended.
	_, _ = io.Copy(io.Discard, os.Stdin)
	for attempt := 1; ; attempt++ {
		out, err := docker("inspect", "--format", `{{index .Config.Labels "plug.test.run"}}`, name)
		if err != nil && strings.Contains(strings.ToLower(string(out)), "no such") {
			fmt.Printf("reaper: %s is already removed\n", name)
			return 0
		}
		if err != nil {
			if attempt < 5 {
				time.Sleep(time.Second)
				continue
			}
			fmt.Printf("reaper: cannot identify %s: %v\n", name, err)
			return 1
		}
		if got := strings.TrimSpace(string(out)); got != label {
			fmt.Printf("reaper: %s carries another run label; not removed\n", name)
			return 1
		}
		if out, err := docker("rm", "-f", "-v", name); err != nil {
			fmt.Printf("reaper: remove %s: %v %s\n", name, err, out)
			return 1
		}
		fmt.Printf("reaper: removed disposable PostgreSQL container %s (label plug.test.run=%s) after the test process ended without removing it\n", name, label)
		return 0
	}
}
