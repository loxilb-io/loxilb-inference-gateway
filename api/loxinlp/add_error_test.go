/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package loxinlp

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
	nlp "github.com/vishvananda/netlink"
)

// Adding an address the interface already has returns the kernel's EEXIST,
// so the caller can tell it from a failure. Needs CAP_NET_ADMIN; the add is
// refused by the kernel and changes nothing.
func TestAddIfaceAddrExistingAddressIsEEXIST(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to send an address add to the kernel")
	}
	lo, err := nlp.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := nlp.AddrList(lo, nlp.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	present := false
	for _, a := range addrs {
		if ones, _ := a.Mask.Size(); a.IP.Equal(net.IPv4(127, 0, 0, 1)) && ones == 8 {
			present = true
		}
	}
	if !present {
		t.Fatalf("lo does not hold 127.0.0.1/8 (%v); the add would change the host", addrs)
	}
	if err := AddIfaceAddr("127.0.0.1/8", "lo"); !errors.Is(err, syscall.EEXIST) {
		t.Fatalf("AddIfaceAddr of an address lo holds: %v, want EEXIST", err)
	}
}

type addrAddHook struct {
	cmn.NetHookInterface
	err error
}

func (h addrAddHook) NetAddrAdd(*cmn.IPAddrMod) (int, error) { return -1, h.err }

// An interface the kernel does not know goes to the datapath hook, and the
// hook's error comes back to the caller as it is.
func TestAddIfaceAddrDatapathErrorReturned(t *testing.T) {
	prev := hooks
	t.Cleanup(func() { hooks = prev })
	want := errors.New("datapath refused the address")
	hooks = addrAddHook{err: want}
	if err := AddIfaceAddr("192.0.2.1/32", "nosuchdev0"); !errors.Is(err, want) {
		t.Fatalf("AddIfaceAddr on an unknown interface: %v, want the hook's error", err)
	}
}

// A VxLAN bridge on an endpoint interface that does not exist fails with
// ENODEV, which the API answers 404; the integer form keeps its code 404.
func TestAddVxLANBridgeMissingEndpointIsENODEV(t *testing.T) {
	const id, ep = 16000001, "nosuchep0"
	if _, err := nlp.LinkByName("vxlan16000001"); err == nil {
		t.Skip("a bridge vxlan16000001 exists on this host")
	}
	if err := AddVxLANBridge(id, ep); !errors.Is(err, syscall.ENODEV) {
		t.Fatalf("AddVxLANBridge on a missing endpoint: %v, want ENODEV", err)
	}
	if ret := AddVxLANBridgeNoHook(id, ep); ret != 404 {
		t.Fatalf("AddVxLANBridgeNoHook on a missing endpoint: %d, want 404", ret)
	}
}
