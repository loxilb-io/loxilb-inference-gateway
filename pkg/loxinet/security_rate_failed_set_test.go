/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package loxinet

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"unsafe"
)

// fakeSecurityRateMaps stands in for the two kernel maps the security rate
// configuration writes: the one config entry and the allow list.
type fakeSecurityRateMaps struct {
	config    []byte
	allowList map[string]bool
	failAdd   string
}

// allowListKey names an allow-list entry of the IPv4 map as "a.b.c.d/len".
// The key is the prefix length followed by the address bytes.
func allowListKey(key unsafe.Pointer) string {
	prefixLen := *(*uint32)(key)
	addr := (*[4]byte)(unsafe.Add(key, 4))
	return fmt.Sprintf("%d.%d.%d.%d/%d", addr[0], addr[1], addr[2], addr[3], prefixLen)
}

func (f *fakeSecurityRateMaps) entries() []string {
	names := make([]string, 0, len(f.allowList))
	for name := range f.allowList {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// installFakeSecurityRateMaps puts the fake behind the map calls of
// DpSecurityRateConfigSet for the length of the test.
func installFakeSecurityRateMaps(t *testing.T) *fakeSecurityRateMaps {
	t.Helper()
	f := &fakeSecurityRateMaps{allowList: make(map[string]bool)}
	savedConfigFd, savedLookup, savedUpdate := secRateConfigMapFd, secRateConfigLookup, secRateConfigUpdate
	savedListFd, savedDel, savedAdd := secRateWhitelistMapFd, secRateWhitelistDel, secRateWhitelistAdd
	t.Cleanup(func() {
		secRateConfigMapFd, secRateConfigLookup, secRateConfigUpdate = savedConfigFd, savedLookup, savedUpdate
		secRateWhitelistMapFd, secRateWhitelistDel, secRateWhitelistAdd = savedListFd, savedDel, savedAdd
	})

	secRateConfigMapFd = func() int { return 3 }
	secRateConfigLookup = func(_ int, _, value unsafe.Pointer) int {
		if f.config == nil {
			return -1
		}
		copy((*[56]byte)(value)[:], f.config)
		return 0
	}
	secRateConfigUpdate = func(_ int, _, value unsafe.Pointer) int {
		f.config = append([]byte(nil), (*[56]byte)(value)[:]...)
		return 0
	}
	secRateWhitelistMapFd = func(int) int { return 4 }
	secRateWhitelistDel = func(_ int, key unsafe.Pointer) {
		delete(f.allowList, allowListKey(key))
	}
	secRateWhitelistAdd = func(_ int, key, _ unsafe.Pointer) int {
		name := allowListKey(key)
		if name == f.failAdd {
			return -1
		}
		f.allowList[name] = true
		return 0
	}
	return f
}

// A set whose allow-list entry cannot be programmed is refused, and the
// datapath is left with the thresholds and the allow list of the set before
// it, which is what a read reports. The first four bytes of the config entry
// are its version, which may move; the thresholds follow.
func TestSecurityRateSetThatFailsKeepsTheConfigAndTheAllowList(t *testing.T) {
	if !securityRateRuntimeConfig {
		t.Skip("this build has no security rate config map")
	}
	maps := installFakeSecurityRateMaps(t)
	e := &DpEbpfH{}

	first := SecurityRateConfig{SYNEnabled: true, SYNThreshold: 111, WhitelistIPs: []string{"192.0.2.0/24"}}
	if err := e.DpSecurityRateConfigSet(first); err != nil {
		t.Fatalf("first set: %v", err)
	}
	if len(maps.config) != 56 || !reflect.DeepEqual(maps.entries(), []string{"192.0.2.0/24"}) {
		t.Fatalf("after the first set: config entry of %d bytes, allow list %v; want 56 bytes and [192.0.2.0/24]", len(maps.config), maps.entries())
	}
	thresholds := append([]byte(nil), maps.config[4:]...)

	maps.failAdd = "203.0.113.0/24"
	second := SecurityRateConfig{SYNEnabled: true, SYNThreshold: 222, WhitelistIPs: []string{"198.51.100.0/24", "203.0.113.0/24"}}
	err := e.DpSecurityRateConfigSet(second)
	if err == nil || !strings.Contains(err.Error(), "whitelist entries") {
		t.Fatalf("set with an allow-list entry that cannot be programmed: %v, want the failure of that entry", err)
	}
	if !bytes.Equal(maps.config[4:], thresholds) {
		t.Errorf("config entry after the refused set: SYN threshold %d, want 111 and every other threshold as before",
			binary.NativeEndian.Uint32(maps.config[4:8]))
	}
	if got := maps.entries(); !reflect.DeepEqual(got, []string{"192.0.2.0/24"}) {
		t.Errorf("allow list after the refused set: %v, want [192.0.2.0/24]", got)
	}
	if got := e.prevSecurityRateWhitelistIPs; !reflect.DeepEqual(got, []string{"192.0.2.0/24"}) {
		t.Errorf("allow list recorded for the next set: %v, want [192.0.2.0/24]", got)
	}
}
