/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package loxinet

import (
	"net"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
	bfd "github.com/loxilb-io/loxilb/pkg/proto"
)

// The first BFD session of an instance records the keepalive peer, source
// and interval and makes BGP wait for a role. When the session table then
// refuses the session, none of that stays.
func TestFirstBFDSessionThatIsRefusedLeavesTheKeepaliveSettings(t *testing.T) {
	savedBGP := mh.bgp
	mh.bgp = &GoBgpH{}
	t.Cleanup(func() { mh.bgp = savedBGP })

	remote, source := net.ParseIP("198.51.100.1"), net.ParseIP("198.51.100.2")
	ch := &CIStateH{Bs: newBFDTable(), ClusterMap: map[string]*ClusterInstance{cmn.CIDefault: {}}, RemoteIP: remote, SourceIP: source, Interval: 777777}

	// The interval passes the checks of the cluster code; a retry count of
	// zero is refused by the session table only.
	_, err := ch.CIBFDSessionAdd(cmn.BFDMod{Instance: cmn.CIDefault, RemoteIP: net.ParseIP("192.0.2.2"), SourceIP: net.ParseIP("192.0.2.1"), Interval: bfd.BFDMinSysTXIntervalUs, RetryCount: 0})
	if err == nil {
		t.Fatalf("a first session with retry count 0 was accepted")
	}
	if ch.SpawnKa {
		t.Errorf("the refused session left the keepalive marked as started")
	}
	if !ch.RemoteIP.Equal(remote) || !ch.SourceIP.Equal(source) || ch.Interval != 777777 {
		t.Errorf("keepalive settings after the refused session: remote %v source %v interval %d, want %v %v 777777",
			ch.RemoteIP, ch.SourceIP, ch.Interval, remote, source)
	}
	if mh.bgp.requireRole.Load() {
		t.Errorf("the refused session left BGP waiting for a role")
	}
}
