/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package models

import (
	"strings"
	"testing"

	"github.com/go-openapi/strfmt"
)

// Upper bounds the domain enforces are stated in the schema, so the generated
// validation refuses a value above them before any handler runs.
func TestLoadbalancerInactiveTimeoutMaximum(t *testing.T) {
	if err := (&LoadbalanceEntryServiceArguments{InactiveTimeOut: 86400}).Validate(strfmt.Default); err != nil && strings.Contains(err.Error(), "inactiveTimeOut") {
		t.Fatalf("86400 refused: %v", err)
	}
	err := (&LoadbalanceEntryServiceArguments{InactiveTimeOut: 86401}).Validate(strfmt.Default)
	if err == nil || !strings.Contains(err.Error(), "inactiveTimeOut") {
		t.Fatalf("86401: %v, want a refusal naming inactiveTimeOut", err)
	}
}

func TestBFDIntervalMaximum(t *testing.T) {
	if err := (&BfdEntry{Interval: 1<<32 - 1}).Validate(strfmt.Default); err != nil && strings.Contains(err.Error(), "interval") {
		t.Fatalf("4294967295 refused: %v", err)
	}
	err := (&BfdEntry{Interval: 1 << 32}).Validate(strfmt.Default)
	if err == nil || !strings.Contains(err.Error(), "interval") {
		t.Fatalf("4294967296: %v, want a refusal naming interval", err)
	}
}
