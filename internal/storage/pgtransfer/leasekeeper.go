package pgtransfer

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const (
	// verifyLeaseTTL is the lifetime of the verification lease. The stock driver
	// starts a local timer and never renews by itself, so the verifier renews it.
	verifyLeaseTTL = 30 * time.Second
	// verifyLeaseRenewEvery is how often the verifier renews: three times per
	// lifetime, so one slow or lost heartbeat does not end the lease.
	verifyLeaseRenewEvery = 10 * time.Second
)

// leaseKeeper renews an active lease in the background for as long as a long
// verification pass needs it. A pass over a large ledger can outlast the lease
// lifetime, and an expired lease would make later stock lookups that need it
// fail, or let the release succeed on a lease that no longer excluded anyone.
//
// A renewal that fails, or a lease the driver reports lost, cancels the pass's
// context with ErrLeaseLost as its cause and is returned by stop. stop ends the
// goroutine and waits for it, so the lease can be released with no heartbeat
// left in flight, and then looks at the driver's loss signal once more, itself:
// the goroutine may have been stopped, or have had its renewal cancelled, at the
// moment the driver signalled, and a loss it did not see must still fail the pass.
// The check is the lease's validity point: nothing that happens after it, not
// even a release that clears an expired epoch, can make the pass pass.
type leaseKeeper struct {
	lease    driver.ActiveLease
	cancel   context.CancelCauseFunc
	runCtx   context.Context
	runStop  context.CancelFunc
	stopCh   chan struct{}
	done     chan struct{}
	once     sync.Once
	mu       sync.Mutex
	renewals uint64
	err      error
}

// startLeaseKeeper begins renewing lease every interval. cancel, if not nil, is
// called with the loss as its cause when the lease cannot be kept.
func startLeaseKeeper(ctx context.Context, lease driver.ActiveLease, every time.Duration, cancel context.CancelCauseFunc) *leaseKeeper {
	k := &leaseKeeper{lease: lease, cancel: cancel, stopCh: make(chan struct{}), done: make(chan struct{})}
	k.runCtx, k.runStop = context.WithCancel(ctx)
	go k.run(every)
	return k
}

func (k *leaseKeeper) run(every time.Duration) {
	defer close(k.done)
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-k.stopCh:
			return
		case <-k.runCtx.Done():
			return
		case <-k.lease.Lost():
			k.fail(leaseLossError(nil))
			return
		case <-ticker.C:
			renewCtx, cancel := context.WithTimeout(k.runCtx, every)
			err := k.lease.Renew(renewCtx)
			cancel()
			if err != nil {
				// A renewal cancelled because the keeper is stopping is no loss, unless
				// the driver signalled one, or fenced the lease, while it was in flight.
				if k.runCtx.Err() != nil && !k.lossSignalled(err) {
					return
				}
				k.fail(leaseLossError(err))
				return
			}
			k.mu.Lock()
			k.renewals++
			k.mu.Unlock()
		}
	}
}

func (k *leaseKeeper) fail(err error) {
	k.mu.Lock()
	if k.err == nil {
		k.err = err
	}
	k.mu.Unlock()
	if k.cancel != nil {
		k.cancel(err)
	}
}

// lossSignalled reports whether the driver has already signalled the lease lost,
// or the failed renewal says it was fenced. It never blocks.
func (k *leaseKeeper) lossSignalled(renewErr error) bool {
	var fenced driver.ErrFenced
	if renewErr != nil && errors.As(renewErr, &fenced) {
		return true
	}
	select {
	case <-k.lease.Lost():
		return true
	default:
		return false
	}
}

// stop ends renewal, waits for the goroutine, and reports how many renewals
// succeeded and the loss, if one occurred. After the goroutine has ended it checks
// the driver's loss signal itself, so a loss signalled before or during stop is
// always reported, whichever way the goroutine's select went. It is safe to call
// more than once.
func (k *leaseKeeper) stop() (renewals uint64, err error) {
	k.once.Do(func() {
		close(k.stopCh)
		k.runStop()
		<-k.done
		if k.lossSignalled(nil) {
			k.fail(leaseLossError(nil))
		}
	})
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.renewals, k.err
}

// leaseLossError reduces a renewal failure to text that cannot carry a
// credential. A fenced lease names its epochs, which are plain numbers; any other
// failure keeps only its SQLSTATE and a fixed message.
func leaseLossError(err error) error {
	if err == nil {
		return fmt.Errorf("%w: the driver reported the lease lost", ErrLeaseLost)
	}
	var fenced driver.ErrFenced
	if errors.As(err, &fenced) {
		return fmt.Errorf("%w: fenced (expected epoch %d, observed %d)", ErrLeaseLost, fenced.ExpectedEpoch, fenced.ObservedEpoch)
	}
	return fmt.Errorf("%w: %w", ErrLeaseLost, safeErr("renew the verification lease", err))
}

// joinErrors keeps every non-nil error, so a failure that follows another, such
// as a lease release after a failed pass, never hides the first.
func joinErrors(first, second error) error {
	switch {
	case first == nil:
		return second
	case second == nil:
		return first
	}
	return errors.Join(first, second)
}
