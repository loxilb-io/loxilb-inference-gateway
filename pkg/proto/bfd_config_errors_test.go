/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package bfd

import (
	"net"
	"strconv"
	"strings"
	"testing"
)

// A refused session add says which field broke which bound.
func TestBFDAddRefusalNamesTheField(t *testing.T) {
	bs := &Struct{BFDSessMap: make(map[string]*bfdSession)}
	args := ConfigArgs{RemoteIP: "127.0.0.1", SourceIP: "127.0.0.1", Port: 3784,
		Interval: BFDMinSysTXIntervalUs - 1, Multi: 3, Instance: "default"}
	err := bs.BFDAddRemote(args, discardBFDNotify{})
	if err == nil || !strings.Contains(err.Error(), "interval") || !strings.Contains(err.Error(), strconv.Itoa(BFDMinSysTXIntervalUs)) {
		t.Errorf("interval below the floor: %v, want a message naming interval and %d", err, BFDMinSysTXIntervalUs)
	}
	args.Interval, args.Multi = BFDMinSysTXIntervalUs, 0
	err = bs.BFDAddRemote(args, discardBFDNotify{})
	if err == nil || !strings.Contains(err.Error(), "retryCount") {
		t.Errorf("zero retry count: %v, want a message naming retryCount", err)
	}
	if len(bs.BFDSessMap) != 0 {
		t.Errorf("a refused add stored a session")
	}
}

// An update of an existing session that omits the source keeps the stored
// source and applies the other fields.
func TestBFDUpdateWithoutSourceKeepsIt(t *testing.T) {
	f := newLifecycleFixture(t, discardBFDNotify{})
	defer f.bs.BFDDeleteRemote(f.args)
	close(f.gate)
	args := f.args
	args.SourceIP = ""
	args.Interval += 50000
	if err := f.bs.BFDAddRemote(args, discardBFDNotify{}); err != nil {
		t.Fatalf("update without a source refused: %v", err)
	}
	rows, err := f.bs.BFDGet()
	if err != nil || len(rows) != 1 || rows[0].Interval != uint64(args.Interval) || !rows[0].SourceIP.Equal(net.ParseIP(f.args.SourceIP)) {
		t.Fatalf("after an update without a source: %+v %v", rows, err)
	}
}

// An update that names another source is refused, and the refusal names the
// field.
func TestBFDUpdateWithAnotherSourceNamesTheField(t *testing.T) {
	f := newLifecycleFixture(t, discardBFDNotify{})
	defer f.bs.BFDDeleteRemote(f.args)
	close(f.gate)
	args := f.args
	args.SourceIP = "127.0.0.2"
	err := f.bs.BFDAddRemote(args, discardBFDNotify{})
	if err == nil || !strings.Contains(err.Error(), "sourceIp") {
		t.Fatalf("changed source: %v, want a refusal naming sourceIp", err)
	}
}
