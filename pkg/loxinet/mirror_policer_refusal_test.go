/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package loxinet

import (
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
	tk "github.com/loxilb-io/loxilb/internal/tk"
)

// The answers to an add under a listed name whose settings differ.
const (
	mirrorOtherSettingsRefusal  = "mirr-exist error: cant modify an existing mirror (delete and re-create)"
	policerOtherSettingsRefusal = "pol-exist error: cant modify an existing policer (delete and re-create)"
)

// An add of a mirror under a listed name with other settings is refused:
// the listed mirror is not deleted and stays as it was.
func TestMirrorAddWithOtherSettingsIsRefusedAndKeepsTheEntry(t *testing.T) {
	savedDP := mh.dp
	mh.dp = &DpH{ToDpCh: make(chan interface{}, 8)}
	t.Cleanup(func() { mh.dp = savedDP })

	zone := &Zone{Ports: PortInit()}
	mirrors := &MirrH{MirrMap: make(map[MirrKey]*MirrEntry), Zone: zone, Mark: tk.NewCounter(1, MaxMirrors)}
	target := cmn.MirrObj{MirrObjName: "absent", AttachMent: cmn.MirrAttachPort}
	if _, err := mirrors.MirrAdd("m1", cmn.MirrInfo{MirrType: cmn.MirrTypeSpan, MirrPort: "absent-a"}, target); err != nil {
		t.Fatalf("first add: %v", err)
	}
	stored := mirrors.MirrMap[MirrKey{Name: "m1"}]
	queued := len(mh.dp.ToDpCh)

	rc, err := mirrors.MirrAdd("m1", cmn.MirrInfo{MirrType: cmn.MirrTypeSpan, MirrPort: "absent-b"}, target)
	if err == nil || rc != MirrExistsErr {
		t.Errorf("add under the listed name with another port: rc=%d err=%v, want a refusal with rc=%d", rc, err, MirrExistsErr)
	} else if err.Error() != mirrorOtherSettingsRefusal {
		t.Errorf("refusal text %q, want %q", err.Error(), mirrorOtherSettingsRefusal)
	}
	if got := mirrors.MirrMap[MirrKey{Name: "m1"}]; got != stored {
		t.Errorf("the listed mirror was replaced by another entry")
	} else if got.Info.MirrPort != "absent-a" {
		t.Errorf("port of the listed mirror: %q, want absent-a", got.Info.MirrPort)
	}
	if got := len(mh.dp.ToDpCh) - queued; got != 0 {
		t.Errorf("datapath work sent by the refused add: %d, want 0", got)
	}
}

// An add of a policer under a listed name with other settings is refused:
// the listed policer is not deleted and stays as it was.
func TestPolicerAddWithOtherSettingsIsRefusedAndKeepsTheEntry(t *testing.T) {
	savedDP := mh.dp
	mh.dp = &DpH{ToDpCh: make(chan interface{}, 8)}
	t.Cleanup(func() {
		mh.dp = savedDP
		(&PolH{}).publishAttachment()
	})

	zone := &Zone{Ports: PortInit()}
	pols := &PolH{PolMap: make(map[PolKey]*PolEntry), Zone: zone, Mark: tk.NewCounter(1, MaxPols)}
	zone.Pols = pols
	target := cmn.PolObj{PolObjName: "absent", AttachMent: cmn.PolAttachPort}
	if _, err := pols.PolAdd("p1", cmn.PolInfo{CommittedInfoRate: MinPolRate}, target); err != nil {
		t.Fatalf("first add: %v", err)
	}
	stored := pols.PolMap[PolKey{PolName: "p1"}]
	queued := len(mh.dp.ToDpCh)

	rc, err := pols.PolAdd("p1", cmn.PolInfo{CommittedInfoRate: 2 * MinPolRate}, target)
	if err == nil || rc != PolExistsErr {
		t.Errorf("add under the listed name with another rate: rc=%d err=%v, want a refusal with rc=%d", rc, err, PolExistsErr)
	} else if err.Error() != policerOtherSettingsRefusal {
		t.Errorf("refusal text %q, want %q", err.Error(), policerOtherSettingsRefusal)
	}
	if got := pols.PolMap[PolKey{PolName: "p1"}]; got != stored {
		t.Errorf("the listed policer was replaced by another entry")
	} else if got.Info.CommittedInfoRate != MinPolRate*1000000 {
		t.Errorf("rate of the listed policer: %d, want %d", got.Info.CommittedInfoRate, MinPolRate*1000000)
	}
	if got := len(mh.dp.ToDpCh) - queued; got != 0 {
		t.Errorf("datapath work sent by the refused add: %d, want 0", got)
	}
}
