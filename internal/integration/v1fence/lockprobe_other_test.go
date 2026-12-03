//go:build !linux

package v1fence_test

import (
	"runtime"
	"testing"
)

// TEST-ONLY SQLite lock probe, unavailable outside Linux: it needs inotify
// to observe opens of the SQLite driver's publication and head lock files.
// It reports itself unavailable by failing the test that asks for it, so a
// missing probe can never pass as zero lock opens.
type lockProbe struct{ t *testing.T }

// lockProbeEvent mirrors the Linux probe's event type.
type lockProbeEvent struct {
	Lock   string `json:"lock,omitempty"`
	Marker string `json:"marker,omitempty"`
}

// lockOpens mirrors the Linux probe's count.
type lockOpens struct {
	Start       string `json:"start"`
	End         string `json:"end"`
	Publication int    `json:"publicationOpens"`
	Head        int    `json:"headOpens"`
}

// lockProbeAvailable reports whether this OS can run the lock probe.
const lockProbeAvailable = false

func lockProbeUnavailable(t *testing.T) {
	t.Helper()
	t.Fatalf("TEST-ONLY SQLite lock probe is unavailable on %s: it needs Linux inotify; the lock-open evidence cannot be collected", runtime.GOOS)
}

func newLockProbe(t *testing.T, _ string) *lockProbe {
	t.Helper()
	lockProbeUnavailable(t)
	return &lockProbe{t: t}
}

func (p *lockProbe) mark(string) { p.t.Helper(); lockProbeUnavailable(p.t) }

func (p *lockProbe) markErr(string) error {
	return errLockProbeUnavailable
}

func (p *lockProbe) count(string, string) lockOpens {
	p.t.Helper()
	lockProbeUnavailable(p.t)
	return lockOpens{}
}

type lockProbeError string

func (e lockProbeError) Error() string { return string(e) }

const errLockProbeUnavailable = lockProbeError("TEST-ONLY SQLite lock probe is unavailable: it needs Linux inotify")
