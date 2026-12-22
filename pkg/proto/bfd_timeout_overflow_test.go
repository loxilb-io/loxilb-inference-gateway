/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package bfd

import (
	"math"
	"net"
	"testing"
)

// The detection time is the peer's multiplier times the larger of the peer's
// transmit interval and the local receive interval. At the largest values a
// session accepts it exceeds 32 bits; it must not wrap.
func TestBFDDetectionTimeDoesNotWrap(t *testing.T) {
	for _, tc := range []struct {
		name       string
		interval   uint32
		localMulti uint8
		peerMulti  uint8
		peerTx     uint32
	}{
		{"largest local interval, peer multiplier 255", math.MaxUint32, 3, math.MaxUint8, BFDMinSysTXIntervalUs},
		{"largest local interval and multiplier, peer multiplier 2", math.MaxUint32, math.MaxUint8, 2, BFDMinSysTXIntervalUs},
		{"peer interval 2^31 times 2", BFDMinSysTXIntervalUs, 3, 2, 1 << 31},
		{"largest peer interval and multiplier", BFDMinSysTXIntervalUs, 3, math.MaxUint8, math.MaxUint32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			gate := make(chan struct{})
			bs := &Struct{BFDSessMap: make(map[string]*bfdSession)}
			args := ConfigArgs{RemoteIP: "127.0.0.1", SourceIP: "127.0.0.1", Port: uint16(peer.LocalAddr().(*net.UDPAddr).Port), Interval: tc.interval, Multi: tc.localMulti, Instance: "timeout", StartGate: gate}
			if err := bs.BFDAddRemote(args, discardBFDNotify{}); err != nil {
				t.Fatal(err)
			}
			defer bs.BFDDeleteRemote(args)
			close(gate)
			sess := bs.BFDSessMap[args.RemoteIP]
			sess.RunSessionSM(&WireRaw{State: BFDDown, Multi: tc.peerMulti, Disc: 1, DesMinTxInt: tc.peerTx})
			sess.Mutex.RLock()
			got := uint64(sess.TimeOut)
			sess.Mutex.RUnlock()
			// The detection time is the peer's multiplier times the
			// slower of the peer's transmit and our receive interval.
			want := uint64(tc.peerMulti) * uint64(max(tc.peerTx, tc.interval))
			if got != want {
				t.Fatalf("detection time %d us, want %d us", got, want)
			}
		})
	}
}
