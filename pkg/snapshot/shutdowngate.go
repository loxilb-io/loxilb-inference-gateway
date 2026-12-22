/*
 * Copyright (c) 2026 LoxiLB Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package snapshot

import (
	"context"
	"errors"
	"sync"
)

// ErrShutdownInProgress is what WriteThrough returns once BeginShutdown has
// run: nothing is persisted after a shutdown has begun.
var ErrShutdownInProgress = errors.New("snapshot: shutdown in progress, nothing persisted")

// The shutdown tears the running config down (load-balancer rules, their
// routes and addresses). A write-through in that window would persist the
// torn-down state as the next generation of snapshot.json, and the next
// boot would restore it. Seen with the auto-persist debouncer: a timer
// armed by a config change shortly before SIGTERM fired after the rules
// were deleted. Once BeginShutdown has run, WriteThrough writes nothing and
// the debouncer fires nothing; WaitWriteThroughs waits for a write that had
// already started.
var shutdownGate struct {
	mu      sync.Mutex
	begun   bool
	writing int
	idle    chan struct{} // closed when writing drops to 0 while begun
}

// BeginShutdown marks the shutdown as begun. It does not wait.
func BeginShutdown() {
	shutdownGate.mu.Lock()
	shutdownGate.begun = true
	shutdownGate.mu.Unlock()
}

// ShutdownBegun reports whether BeginShutdown has run.
func ShutdownBegun() bool {
	shutdownGate.mu.Lock()
	defer shutdownGate.mu.Unlock()
	return shutdownGate.begun
}

// WaitWriteThroughs returns when no write-through is writing, or with the
// context's error when ctx ends first. On that expiry the gate stays
// closed: no new write starts, and only a write already writing can still
// complete.
func WaitWriteThroughs(ctx context.Context) error {
	shutdownGate.mu.Lock()
	if shutdownGate.writing == 0 {
		shutdownGate.mu.Unlock()
		return nil
	}
	if shutdownGate.idle == nil {
		shutdownGate.idle = make(chan struct{})
	}
	idle := shutdownGate.idle
	shutdownGate.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// enterWrite admits a write-through to the disk write, unless a shutdown
// has begun. A caller it admits calls leaveWrite when done.
func enterWrite() bool {
	shutdownGate.mu.Lock()
	defer shutdownGate.mu.Unlock()
	if shutdownGate.begun {
		return false
	}
	shutdownGate.writing++
	return true
}

func leaveWrite() {
	shutdownGate.mu.Lock()
	defer shutdownGate.mu.Unlock()
	shutdownGate.writing--
	if shutdownGate.writing == 0 && shutdownGate.idle != nil {
		close(shutdownGate.idle)
		shutdownGate.idle = nil
	}
}
