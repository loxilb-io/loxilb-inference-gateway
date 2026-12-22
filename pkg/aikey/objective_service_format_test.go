/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package aikey

import (
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

// An objective's services name the rules it classifies as VIP:port, the key
// the datapath builds from an IPv4 address and a decimal port. A value that
// can never be such a key is refused on write.
func TestObjectiveServiceMustBeIPv4AndPort(t *testing.T) {
	for _, svc := range []string{
		"999.1.1.1:99999", // address and port out of range
		"10.0.0.1:99999",  // port out of range
		"10.0.0.1:0",      // port zero
		"[::1]:80",        // IPv6
		"host:80",         // a name, not an address
		"10.0.0.1",        // no port
		"10.0.0.1:http",   // a port name, not a number
	} {
		if _, err := ValidateObjective(cmn.AIObjectiveEntry{Name: "o", Services: []string{svc}}); err == nil {
			t.Errorf("service %q was accepted", svc)
		}
	}
}

// A well-formed service is stored in the datapath's own spelling, so two
// spellings of one key are one service.
func TestObjectiveServiceStoredCanonical(t *testing.T) {
	got, err := ValidateObjective(cmn.AIObjectiveEntry{Name: "o", Services: []string{"10.0.0.1:080", "10.0.0.1:80"}})
	if err != nil {
		t.Fatalf("well-formed services refused: %v", err)
	}
	if len(got.Services) != 1 || got.Services[0] != "10.0.0.1:80" {
		t.Fatalf("services stored as %q, want [10.0.0.1:80]", got.Services)
	}
}
