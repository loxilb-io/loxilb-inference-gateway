package snapshot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// resetShutdownGate reopens the gate after the test. Each test joins its own
// goroutines before it returns, so no write-through is writing by then.
func resetShutdownGate(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		shutdownGate.mu.Lock()
		shutdownGate.begun = false
		shutdownGate.idle = nil
		shutdownGate.mu.Unlock()
	})
}

// persistedFixture writes a first generation to a temp dir and returns the
// hooks, the dir and the persisted bytes.
func persistedFixture(t *testing.T) (*mockHooks, string, []byte) {
	t.Helper()
	h := newMockHooks()
	dir := t.TempDir()
	if _, _, err := WriteThrough(h, "test", "test", dir); err != nil {
		t.Fatal(err)
	}
	return h, dir, readPersisted(t, dir)
}

func readPersisted(t *testing.T, dir string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, PersistFileName))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// stallFileSync makes the next fsync of writeAtomic block until release is
// closed; entered is closed when it starts blocking.
func stallFileSync(t *testing.T) (entered, release chan struct{}) {
	t.Helper()
	entered, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	swapSyncSeams(t, func(f *os.File) error {
		once.Do(func() {
			close(entered)
			<-release
		})
		return f.Sync()
	}, nil)
	return entered, release
}

func TestAutoPersisterKickPendingAtShutdownDoesNotFire(t *testing.T) {
	resetShutdownGate(t)
	var fires atomic.Int32
	a := NewAutoPersister(30*time.Millisecond, func() { fires.Add(1) })
	defer a.Stop()
	a.Kick()
	BeginShutdown()
	time.Sleep(150 * time.Millisecond)
	if got := fires.Load(); got != 0 {
		t.Fatalf("fires = %d after a kick pending at shutdown, want 0", got)
	}
	a.Kick()
	time.Sleep(100 * time.Millisecond)
	if got := fires.Load(); got != 0 {
		t.Fatalf("fires = %d after a kick during shutdown, want 0", got)
	}
}

func TestWriteThroughAfterShutdownBeginsWritesNothing(t *testing.T) {
	resetShutdownGate(t)
	h, dir, before := persistedFixture(t)
	BeginShutdown()
	if _, _, err := WriteThrough(h, "test", "test", dir); !errors.Is(err, ErrShutdownInProgress) {
		t.Fatalf("WriteThrough after BeginShutdown: err = %v, want ErrShutdownInProgress", err)
	}
	if !bytes.Equal(before, readPersisted(t, dir)) {
		t.Fatal("snapshot.json changed after the shutdown began")
	}
}

func TestWriteThroughCaptureInFlightAtShutdownWritesNothing(t *testing.T) {
	resetShutdownGate(t)
	h, dir, before := persistedFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	h.mutateAt[fmt.Sprintf("NetLbRuleGet#%d", h.callCounts["NetLbRuleGet"]+1)] = func() {
		close(entered)
		<-release
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := WriteThrough(h, "test", "test", dir)
		done <- err
	}()
	<-entered
	BeginShutdown()
	// The capture is not writing yet, so there is nothing to wait for.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := WaitWriteThroughs(ctx); err != nil {
		t.Fatalf("WaitWriteThroughs with only a capture in flight: %v", err)
	}
	close(release)
	if err := <-done; !errors.Is(err, ErrShutdownInProgress) {
		t.Fatalf("capture in flight at shutdown: err = %v, want ErrShutdownInProgress", err)
	}
	if !bytes.Equal(before, readPersisted(t, dir)) {
		t.Fatal("a capture that ran into the shutdown was persisted")
	}
}

func TestWaitWriteThroughsWaitsForWriteInFlight(t *testing.T) {
	resetShutdownGate(t)
	h, dir, _ := persistedFixture(t)
	entered, release := stallFileSync(t)
	done := make(chan error, 1)
	go func() {
		_, _, err := WriteThrough(h, "test", "test", dir)
		done <- err
	}()
	<-entered
	BeginShutdown()
	waited := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		waited <- WaitWriteThroughs(ctx)
	}()
	select {
	case err := <-waited:
		t.Fatalf("WaitWriteThroughs returned (%v) while a write was in flight", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("the write already writing at shutdown: %v", err)
	}
	if err := <-waited; err != nil {
		t.Fatalf("WaitWriteThroughs after the write ended: %v", err)
	}
}

func TestWaitWriteThroughsBoundedAndGateStaysClosed(t *testing.T) {
	resetShutdownGate(t)
	h, dir, before := persistedFixture(t)
	entered, release := stallFileSync(t)
	done := make(chan error, 1)
	go func() {
		_, _, err := WriteThrough(h, "test", "test", dir)
		done <- err
	}()
	<-entered
	BeginShutdown()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := WaitWriteThroughs(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitWriteThroughs with a stalled write: err = %v, want context.DeadlineExceeded", err)
	}
	if !ShutdownBegun() {
		t.Fatal("the gate reopened when the wait expired")
	}
	h2 := newMockHooks()
	if _, _, err := WriteThrough(h2, "test", "test", dir); !errors.Is(err, ErrShutdownInProgress) {
		t.Fatalf("WriteThrough after the wait expired: err = %v, want ErrShutdownInProgress", err)
	}
	if !bytes.Equal(before, readPersisted(t, dir)) {
		t.Fatal("snapshot.json changed while the stalled write had not finished")
	}
	// The write already writing when the shutdown began can still complete.
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("the stalled write: %v", err)
	}
}
