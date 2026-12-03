//go:build linux

package v1fence_test

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TEST-ONLY SQLite lock probe (Linux inotify, standard library only).
//
// The SQLite driver opens <database path>.plug-locks/<hex sha256(name)>
// before every flock attempt on a named store lock (Store.fileLockUntil and
// tryFileLock: os.OpenFile with O_CREATE|O_RDWR, then flock; a refused
// attempt closes and retries). The database path is absolute and symlink
// resolved, as Driver.Open resolves it. Two names matter here:
//
//   - "publication": the cross-process publication gate. The driver runs
//     its only BEGIN IMMEDIATE while holding it (Store.immediateLocked), so
//     every publication (commit, checkpoint, session, finalize, lease
//     renewal and release, store open) opens this file first. WAL readers
//     never open it.
//   - "head": the graph Head lock a write transaction takes
//     (transaction.Head).
//
// The probe watches the lock directory for IN_OPEN on those two files, and
// a private marker directory, both on ONE inotify descriptor, so marker
// creations (mark) are queued in the same kernel event queue, in order,
// with the lock opens. count(start, end) returns the lock opens queued
// strictly between two markers.
//
// What it sees: every open(2) of the two lock files by any process on this
// host, including opens that then fail to take the flock. What it cannot
// see: which request or goroutine opened a file, flock calls themselves,
// BEGIN IMMEDIATE (inferred: the driver never runs it without first opening
// the publication file), guard-stripe locks, the heartbeat journal, or any
// event after the lock directory watch is removed. The kernel merges an
// open identical to the event queued just before it (two concurrent opens
// of the same file with no intervening event), so a count is a lower bound
// on opens and exact for zero; the probe also watches close events on the
// lock directory so sequential opens are never merged. A queue overflow
// (IN_Q_OVERFLOW) or a missing marker fails the test: the evidence would be
// incomplete.
type lockProbe struct {
	t         *testing.T
	lockDir   string
	markerDir string
	locks     map[string]string
	file      *os.File
	lockWD    int32
	markerWD  int32
	done      chan struct{}

	mu       sync.Mutex
	events   []lockProbeEvent
	marks    map[string]bool
	overflow bool
	removed  bool
	readErr  error
}

// lockProbeEvent is one recorded event: a lock open or a marker.
type lockProbeEvent struct {
	Lock   string `json:"lock,omitempty"`
	Marker string `json:"marker,omitempty"`
}

// lockOpens is the count of lock-file opens inside one marker window.
type lockOpens struct {
	Start       string `json:"start"`
	End         string `json:"end"`
	Publication int    `json:"publicationOpens"`
	Head        int    `json:"headOpens"`
}

// lockProbeAvailable reports whether this OS can run the lock probe.
const lockProbeAvailable = true

// The lock file names the SQLite driver derives (hex sha256 of the name).
// The publication name is pinned to the established value as a self-check
// of the derivation.
const publicationLockFile = "3f662004cb4676be8aa8eae1a6a2328aeb693df48ceebb81f492e6b34872f4e7"

func sqliteLockFile(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

// sqliteLockDir derives the lock directory for a SQLite DSN the way
// sqlite.Driver.Open does: optional file: URI, absolute, symlinks resolved,
// plus ".plug-locks". The store must already be open (the directory exists).
func sqliteLockDir(dsn string) (string, error) {
	path := dsn
	if strings.HasPrefix(path, "file:") {
		u, err := url.Parse(path)
		if err != nil {
			return "", err
		}
		path = u.Path
		if path == "" {
			path = u.Opaque
		}
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	dir := path + ".plug-locks"
	info, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory", dir)
	}
	return dir, nil
}

// newLockProbe starts the TEST-ONLY lock probe for the open SQLite store at
// dbPath (for a host store: h.e.dsn). It stops at test cleanup.
func newLockProbe(t *testing.T, dbPath string) *lockProbe {
	t.Helper()
	if got := sqliteLockFile("publication"); got != publicationLockFile {
		t.Fatalf("TEST-ONLY lock probe: publication lock file %s, want %s", got, publicationLockFile)
	}
	lockDir, err := sqliteLockDir(dbPath)
	if err != nil {
		t.Fatalf("TEST-ONLY lock probe: the SQLite store must be open: %v", err)
	}
	markerDir := filepath.Join(t.TempDir(), "lockprobe-markers")
	if err := os.Mkdir(markerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		t.Fatalf("TEST-ONLY lock probe: inotify: %v", err)
	}
	// Close events keep sequential opens of the same file from merging.
	lockWD, err := syscall.InotifyAddWatch(fd, lockDir, syscall.IN_OPEN|syscall.IN_CLOSE_WRITE|syscall.IN_CLOSE_NOWRITE|syscall.IN_ONLYDIR)
	if err != nil {
		_ = syscall.Close(fd)
		t.Fatalf("TEST-ONLY lock probe: watch the lock directory: %v", err)
	}
	markerWD, err := syscall.InotifyAddWatch(fd, markerDir, syscall.IN_CREATE|syscall.IN_ONLYDIR)
	if err != nil {
		_ = syscall.Close(fd)
		t.Fatalf("TEST-ONLY lock probe: watch the marker directory: %v", err)
	}
	// A non-blocking descriptor joins the runtime poller, so Close unblocks
	// the reader. Never call Fd on it: that would make it blocking again.
	file := os.NewFile(uintptr(fd), "inotify")
	p := &lockProbe{t: t, lockDir: lockDir, markerDir: markerDir, file: file, lockWD: int32(lockWD), markerWD: int32(markerWD),
		done: make(chan struct{}), marks: map[string]bool{},
		locks: map[string]string{sqliteLockFile("publication"): "publication", sqliteLockFile("head"): "head"}}
	go p.read()
	t.Cleanup(p.close)
	return p
}

func (p *lockProbe) read() {
	defer close(p.done)
	buf := make([]byte, 64<<10)
	for {
		n, err := p.file.Read(buf)
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				p.mu.Lock()
				p.readErr = err
				p.mu.Unlock()
			}
			return
		}
		p.parse(buf[:n])
	}
}

func (p *lockProbe) parse(buf []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(buf) >= syscall.SizeofInotifyEvent {
		wd := int32(binary.NativeEndian.Uint32(buf[0:4]))
		mask := binary.NativeEndian.Uint32(buf[4:8])
		size := int(binary.NativeEndian.Uint32(buf[12:16]))
		if len(buf) < syscall.SizeofInotifyEvent+size {
			p.readErr = errors.New("truncated inotify event")
			return
		}
		name := strings.TrimRight(string(buf[syscall.SizeofInotifyEvent:syscall.SizeofInotifyEvent+size]), "\x00")
		buf = buf[syscall.SizeofInotifyEvent+size:]
		switch {
		case mask&syscall.IN_Q_OVERFLOW != 0:
			p.overflow = true
		case mask&syscall.IN_IGNORED != 0:
			if wd == p.lockWD || wd == p.markerWD {
				p.removed = true
			}
		case wd == p.lockWD && mask&syscall.IN_OPEN != 0:
			if lock, ok := p.locks[name]; ok {
				p.events = append(p.events, lockProbeEvent{Lock: lock})
			}
		case wd == p.markerWD && mask&syscall.IN_CREATE != 0:
			p.events = append(p.events, lockProbeEvent{Marker: name})
		}
	}
}

// mark creates the marker file name; its creation is queued after every
// lock open that completed before mark was called. Names must be unique.
// It must run on the test goroutine; hooks use markErr.
func (p *lockProbe) mark(name string) {
	p.t.Helper()
	if err := p.markErr(name); err != nil {
		p.t.Fatalf("TEST-ONLY lock probe: %v", err)
	}
}

// markErr is mark without a testing.T, safe on a server-side hook.
func (p *lockProbe) markErr(name string) error {
	if name == "" || strings.ContainsAny(name, "/\x00") {
		return fmt.Errorf("invalid marker name %q", name)
	}
	p.mu.Lock()
	used := p.marks[name]
	p.marks[name] = true
	p.mu.Unlock()
	if used {
		return fmt.Errorf("marker %q already used", name)
	}
	f, err := os.OpenFile(filepath.Join(p.markerDir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// count returns the publication-lock and head-lock opens queued strictly
// between markers start and end (start must precede end). It waits up to
// 10s for both markers to be read and fails the test on a missing marker,
// a queue overflow, a removed watch or a read error.
func (p *lockProbe) count(start, end string) lockOpens {
	p.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		p.mu.Lock()
		if p.overflow {
			p.mu.Unlock()
			p.t.Fatal("TEST-ONLY lock probe: inotify queue overflow (IN_Q_OVERFLOW); the lock-open evidence is incomplete")
		}
		if p.readErr != nil {
			err := p.readErr
			p.mu.Unlock()
			p.t.Fatalf("TEST-ONLY lock probe: read: %v", err)
		}
		from, to := -1, -1
		for i, event := range p.events {
			switch event.Marker {
			case start:
				from = i
			case end:
				to = i
			}
		}
		if from >= 0 && to >= 0 {
			if to < from {
				p.mu.Unlock()
				p.t.Fatalf("TEST-ONLY lock probe: marker %q precedes %q", end, start)
			}
			out := lockOpens{Start: start, End: end}
			for _, event := range p.events[from+1 : to] {
				switch event.Lock {
				case "publication":
					out.Publication++
				case "head":
					out.Head++
				}
			}
			p.mu.Unlock()
			return out
		}
		removed := p.removed
		p.mu.Unlock()
		if removed || time.Now().After(deadline) {
			p.t.Fatalf("TEST-ONLY lock probe: marker %q or %q was not observed (watch removed: %v)", start, end, removed)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (p *lockProbe) close() {
	_ = p.file.Close()
	select {
	case <-p.done:
	case <-time.After(10 * time.Second):
		p.t.Error("TEST-ONLY lock probe reader did not stop")
	}
}
