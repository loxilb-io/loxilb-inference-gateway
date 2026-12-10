/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package common

import (
	"encoding/json"
	"strings"
	"testing"
)

// The persisted form of a rule (snapshot, lbconfig.txt): the presence bits
// are transaction-only, and a rule that never named the fields, or holds
// them at zero, carries no prefix_affinity key at all, as before.
func TestPrefixAffinityPersistedForm(t *testing.T) {
	never, err := json.Marshal(LbServiceArg{ServIP: "192.0.2.40", ServPort: 3001, Proto: "tcp"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(never), "prefix_affinity") {
		t.Fatalf("a rule that never named the fields persists %s", never)
	}
	zero, _ := json.Marshal(LbServiceArg{ServIP: "192.0.2.40", ServPort: 3001, Proto: "tcp",
		PrefixAffinityMatchPctPresent: true, PrefixAffinityBalanceAbsPresent: true})
	if string(zero) != string(never) {
		t.Fatalf("presence bits or zero values persisted:\n%s\n%s", zero, never)
	}
	full, _ := json.Marshal(LbServiceArg{PrefixAffinityMode: "radix", PrefixAffinityMatchPct: 40,
		PrefixAffinityBalanceAbs: 5, PrefixAffinityMatchPctPresent: true})
	var got map[string]json.RawMessage
	if err := json.Unmarshal(full, &got); err != nil {
		t.Fatal(err)
	}
	if string(got["prefix_affinity_mode"]) != `"radix"` || string(got["prefix_affinity_match_pct"]) != "40" ||
		string(got["prefix_affinity_balance_abs"]) != "5" {
		t.Fatalf("persisted %s", full)
	}
	for k := range got {
		if strings.HasSuffix(strings.ToLower(k), "present") {
			t.Fatalf("presence persisted as %q", k)
		}
	}
	var back LbServiceArg
	if err := json.Unmarshal(full, &back); err != nil || back.PrefixAffinityMode != "radix" ||
		back.PrefixAffinityMatchPct != 40 || back.PrefixAffinityBalanceAbs != 5 || back.PrefixAffinityMatchPctPresent {
		t.Fatalf("round trip %+v %v", back, err)
	}
}

// The feature token a controller checks before sending the fields.
func TestPrefixAffinityFeatureToken(t *testing.T) {
	if FeaturePrefixAffinity != "prefix_affinity" {
		t.Fatalf("token %q", FeaturePrefixAffinity)
	}
	n := 0
	for _, f := range VersionFeatures() {
		if f == FeaturePrefixAffinity {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("VersionFeatures lists %s %d times", FeaturePrefixAffinity, n)
	}
}
