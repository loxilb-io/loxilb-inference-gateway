/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package loxinlp

import (
	"errors"
	"net"
	"reflect"
	"testing"

	nlp "github.com/vishvananda/netlink"
)

// fakeVLANLinks stands in for the kernel's links behind the link calls of
// AddVLANMemberNoHook, and records what was created, deleted, set up and
// set down, by name.
type fakeVLANLinks struct {
	links   map[string]nlp.Link
	created []string
	deleted []string
	setUp   []string
	setDown []string
}

// installFakeVLANLinks gives the test a VLAN bridge "vlan100" and a parent
// "eth9" with the given flags, and an attach that always fails.
func installFakeVLANLinks(t *testing.T, parentFlags net.Flags) *fakeVLANLinks {
	t.Helper()
	f := &fakeVLANLinks{links: map[string]nlp.Link{
		"vlan100": &nlp.Bridge{LinkAttrs: nlp.LinkAttrs{Name: "vlan100", Index: 10}},
		"eth9":    &nlp.Dummy{LinkAttrs: nlp.LinkAttrs{Name: "eth9", Index: 11, Flags: parentFlags}},
	}}
	savedByName, savedAdd, savedSetUp := vlanMemberLinkByName, vlanMemberLinkAdd, vlanMemberLinkSetUp
	savedSetMaster, savedDel, savedSetDown := vlanMemberLinkSetMaster, vlanMemberLinkDel, vlanMemberLinkSetDown
	t.Cleanup(func() {
		vlanMemberLinkByName, vlanMemberLinkAdd, vlanMemberLinkSetUp = savedByName, savedAdd, savedSetUp
		vlanMemberLinkSetMaster, vlanMemberLinkDel, vlanMemberLinkSetDown = savedSetMaster, savedDel, savedSetDown
	})

	vlanMemberLinkByName = func(name string) (nlp.Link, error) {
		link, found := f.links[name]
		if !found {
			return nil, errors.New("link not found")
		}
		return link, nil
	}
	vlanMemberLinkAdd = func(link nlp.Link) error {
		f.links[link.Attrs().Name] = link
		f.created = append(f.created, link.Attrs().Name)
		return nil
	}
	vlanMemberLinkSetUp = func(link nlp.Link) error {
		f.setUp = append(f.setUp, link.Attrs().Name)
		return nil
	}
	vlanMemberLinkSetMaster = func(nlp.Link, nlp.Link) error {
		return errors.New("attach refused")
	}
	vlanMemberLinkDel = func(link nlp.Link) error {
		delete(f.links, link.Attrs().Name)
		f.deleted = append(f.deleted, link.Attrs().Name)
		return nil
	}
	vlanMemberLinkSetDown = func(link nlp.Link) error {
		f.setDown = append(f.setDown, link.Attrs().Name)
		return nil
	}
	return f
}

// A tagged member is a sub-interface created for the attach. When the attach
// to the VLAN bridge fails, the sub-interface is deleted again.
func TestTaggedVLANMemberAttachThatFailsDeletesTheCreatedInterface(t *testing.T) {
	f := installFakeVLANLinks(t, net.FlagUp)
	if err := AddVLANMemberNoHook(100, "eth9", true); err == nil {
		t.Fatalf("an attach that the kernel refuses was reported as done")
	}
	if !reflect.DeepEqual(f.created, []string{"eth9.100"}) {
		t.Fatalf("interfaces created: %v, want [eth9.100]", f.created)
	}
	if !reflect.DeepEqual(f.deleted, []string{"eth9.100"}) {
		t.Errorf("interfaces deleted after the failed attach: %v, want [eth9.100]", f.deleted)
	}
	if _, left := f.links["eth9.100"]; left {
		t.Errorf("the created interface eth9.100 is left behind")
	}
}

// An untagged member is the parent itself, which the attach sets up first.
// When the attach fails and the parent was down before, it is set down again.
func TestUntaggedVLANMemberAttachThatFailsSetsTheParentDownAgain(t *testing.T) {
	f := installFakeVLANLinks(t, 0)
	if err := AddVLANMemberNoHook(100, "eth9", false); err == nil {
		t.Fatalf("an attach that the kernel refuses was reported as done")
	}
	if !reflect.DeepEqual(f.setUp, []string{"eth9"}) {
		t.Fatalf("interfaces set up: %v, want [eth9]", f.setUp)
	}
	if !reflect.DeepEqual(f.setDown, []string{"eth9"}) {
		t.Errorf("interfaces set down after the failed attach: %v, want [eth9]", f.setDown)
	}
	if len(f.deleted) != 0 {
		t.Errorf("interfaces deleted after the failed attach: %v, want none", f.deleted)
	}
}

// A parent that was up before the attach stays up when the attach fails,
// and is never deleted.
func TestUntaggedVLANMemberAttachThatFailsLeavesAParentThatWasUp(t *testing.T) {
	f := installFakeVLANLinks(t, net.FlagUp)
	if err := AddVLANMemberNoHook(100, "eth9", false); err == nil {
		t.Fatalf("an attach that the kernel refuses was reported as done")
	}
	if len(f.setDown) != 0 || len(f.deleted) != 0 {
		t.Errorf("after the failed attach: set down %v, deleted %v; want neither", f.setDown, f.deleted)
	}
}
