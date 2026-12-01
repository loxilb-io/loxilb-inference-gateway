/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package loxinet

import (
	"net"
	"sync"
	"testing"
	"time"
)

// A strict KV-exact rule created on a standby has no data-plane pool yet: the
// VIP is on the peer, so the listener is created by the periodic sync only
// when this gateway takes the VIP over. The contract install that the create
// starts finds no pool for as long as the gateway stays standby. When the
// pool appears later, the word must still be installed and the fence lifted;
// otherwise strict KV-exact stays off on the new master until the rule is
// deleted and created again.

// kvLatePoolSetter fails (no pool) until the pool is created, then ACKs.
type kvLatePoolSetter struct {
	mu    sync.Mutex
	pool  bool
	calls int
	acks  int
}

func (s *kvLatePoolSetter) fn(_ net.IP, _ uint16, _ uint8, gen uint32, apiMode, eligible uint8) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if !s.pool {
		return 0, false
	}
	s.acks++
	return KvContractPack(gen, 0, apiMode, eligible), true
}

func (s *kvLatePoolSetter) createPool() {
	s.mu.Lock()
	s.pool = true
	s.mu.Unlock()
}

func (s *kvLatePoolSetter) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls, s.acks
}

func TestKvStrictInstallTakesWhenThePoolIsCreatedLater(t *testing.T) {
	kvDataplaneTestSetup(t)
	prevPace := kvRecreateRetryNs.Load()
	kvRecreateRetryNs.Store(int64(200 * time.Millisecond))
	t.Cleanup(func() { kvRecreateRetryNs.Store(prevPace) })
	s := &kvLatePoolSetter{}
	prev := kvContractSetter_get()
	KvRegisterContractSetter(s.fn)
	t.Cleanup(func() { KvRegisterContractSetter(prev) })

	kvTestRegister(71, "rule-standby", KvContractAPIBoth)
	b, err := KvBindingAllocate("rule-standby", kvTestComponents(1))
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}

	// The create's install, on a standby: no pool for longer than the
	// install's own attempts last (20 x 200 ms).
	kvDataplaneContractInstallAsync(71)
	time.Sleep(5 * time.Second)
	calls, acks := s.counts()
	if acks != 0 || calls == 0 {
		t.Fatalf("set-up: the install must have been tried without a pool (calls %d, acks %d)", calls, acks)
	}
	if !kvSvcDenied(71) {
		t.Fatalf("set-up: a rule whose word is not installed must stay fenced")
	}

	// Take-over: the periodic sync creates the pool.
	s.createPool()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && kvSvcDenied(71) {
		time.Sleep(50 * time.Millisecond)
	}
	if kvSvcDenied(71) {
		_, acks = s.counts()
		t.Fatalf("the pool exists, but the contract word was never installed (acks %d): the rule stays fenced after the take-over", acks)
	}
	if rc := kvBridgeGate(71, b.BindingGen); rc != 0 {
		t.Errorf("after the install ACK the gate refuses the current generation: %d", rc)
	}
}

// A rule deleted while its install still waits for a pool stops being
// retried: nothing is written for a rule that is gone.
func TestKvStrictInstallRetryStopsWhenTheRuleIsDeleted(t *testing.T) {
	kvDataplaneTestSetup(t)
	prevPace := kvRecreateRetryNs.Load()
	kvRecreateRetryNs.Store(int64(200 * time.Millisecond))
	t.Cleanup(func() { kvRecreateRetryNs.Store(prevPace) })
	s := &kvLatePoolSetter{}
	prev := kvContractSetter_get()
	KvRegisterContractSetter(s.fn)
	t.Cleanup(func() { KvRegisterContractSetter(prev) })

	kvTestRegister(72, "rule-gone", KvContractAPIBoth)
	if _, err := KvBindingAllocate("rule-gone", kvTestComponents(1)); err != nil {
		t.Fatalf("allocate: %v", err)
	}
	kvDataplaneContractInstallAsync(72)
	time.Sleep(5 * time.Second)
	KvSvcContractDeregister(72)
	time.Sleep(500 * time.Millisecond)
	before, _ := s.counts()
	s.createPool()
	time.Sleep(time.Second)
	after, acks := s.counts()
	if after != before || acks != 0 {
		t.Errorf("a deleted rule's install was still tried (calls %d -> %d, acks %d)", before, after, acks)
	}
}

// The migration attach (a replace that names a profile on a live profile-less
// rule, rules.go AddLbRule) binds the profile and starts the same install as
// a create. On a standby its pool does not exist either: the word must still
// be installed once the pool is created.
func TestKvStrictMigrationAttachInstallTakesWhenThePoolIsCreatedLater(t *testing.T) {
	kvDataplaneTestSetup(t)
	prevPace := kvRecreateRetryNs.Load()
	kvRecreateRetryNs.Store(int64(200 * time.Millisecond))
	t.Cleanup(func() { kvRecreateRetryNs.Store(prevPace) })
	s := &kvLatePoolSetter{}
	prev := kvContractSetter_get()
	KvRegisterContractSetter(s.fn)
	t.Cleanup(func() { KvRegisterContractSetter(prev) })

	kvTestRegister(73, "rule-migrated", KvContractAPIBoth)
	// The replace's sequence (rules.go, migration attach): bind, then install.
	b, err := KvBindingMigrationAttach("rule-migrated", 73, kvTestComponents(1))
	if err != nil {
		t.Fatalf("migration attach: %v", err)
	}
	kvDataplaneContractInstallAsync(73)
	time.Sleep(5 * time.Second)
	if _, acks := s.counts(); acks != 0 || !kvSvcDenied(73) {
		t.Fatalf("set-up: without a pool nothing is acknowledged and the rule stays fenced (acks %d)", acks)
	}
	s.createPool()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && kvSvcDenied(73) {
		time.Sleep(50 * time.Millisecond)
	}
	if kvSvcDenied(73) {
		t.Fatalf("the pool exists, but the migrated rule's word was never installed")
	}
	if rc := kvBridgeGate(73, b.BindingGen); rc != 0 {
		t.Errorf("after the install ACK the gate refuses the migrated rule's generation: %d", rc)
	}
}

// At take-over the periodic sync pushes the rule's pool and wakes the waiting
// install: the word is taken within a second, not at the next slow attempt.
func TestKvStrictInstallWakeTakesAtOnce(t *testing.T) {
	kvDataplaneTestSetup(t)
	prevPace := kvRecreateRetryNs.Load()
	kvRecreateRetryNs.Store(int64(time.Hour)) // the slow pace never fires in this test
	t.Cleanup(func() { kvRecreateRetryNs.Store(prevPace) })
	s := &kvLatePoolSetter{}
	prev := kvContractSetter_get()
	KvRegisterContractSetter(s.fn)
	t.Cleanup(func() { KvRegisterContractSetter(prev) })

	kvTestRegister(74, "rule-woken", KvContractAPIBoth)
	if _, err := KvBindingAllocate("rule-woken", kvTestComponents(1)); err != nil {
		t.Fatalf("allocate: %v", err)
	}
	kvDataplaneContractInstallAsync(74)
	time.Sleep(5 * time.Second) // the create's 20 attempts are over; the retry waits
	before, _ := s.counts()
	time.Sleep(time.Second)
	if after, _ := s.counts(); after != before {
		t.Fatalf("the waiting retry was tried while no wake came (%d -> %d attempts)", before, after)
	}
	s.createPool()
	KvStrictInstallWake(74)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && kvSvcDenied(74) {
		time.Sleep(20 * time.Millisecond)
	}
	if kvSvcDenied(74) {
		t.Fatalf("woken after the pool was created, the install did not take within 2 s")
	}
	// A wake for a rule with no retry waiting does nothing.
	KvStrictInstallWake(74)
	KvStrictInstallWake(999)
}
