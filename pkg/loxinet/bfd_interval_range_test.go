/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package loxinet

import (
	"net"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
	bfd "github.com/loxilb-io/loxilb/pkg/proto"
)

// A BFD session keeps its interval in 32 bits of microseconds. A larger
// interval is refused before anything is stored, instead of being cut to its
// low 32 bits.
func TestBFDSessionIntervalAbove32BitsRefused(t *testing.T) {
	ch := &CIStateH{SpawnKa: true, Bs: new(bfd.Struct), ClusterMap: map[string]*ClusterInstance{cmn.CIDefault: {}}}
	bm := cmn.BFDMod{Instance: cmn.CIDefault, RemoteIP: net.ParseIP("192.0.2.2"), SourceIP: net.ParseIP("192.0.2.1"), RetryCount: 3}
	bm.Interval = 1<<32 + 100000 // its low 32 bits pass the floor
	if args, _, err := ch.bfdSessionAddArgs(bm); err == nil || !strings.Contains(err.Error(), "interval") {
		t.Fatalf("interval %d: err %v (session interval %d), want a refusal naming interval", bm.Interval, err, args.Interval)
	}
	bm.Interval = 1<<32 - 1
	if _, _, err := ch.bfdSessionAddArgs(bm); err != nil {
		t.Fatalf("interval %d, the largest a session holds, refused: %v", bm.Interval, err)
	}
}
