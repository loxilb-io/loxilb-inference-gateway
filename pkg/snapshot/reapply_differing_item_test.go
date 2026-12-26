/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package snapshot

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

// The refusals of an add under a listed key whose settings differ, by
// domain. A re-apply skips an item that is already there as it is; it must
// not skip one that is there with other settings, or it would report a
// state it did not reach.
var differingItemRefusals = []struct {
	domain string
	hook   string
	text   string
}{
	{DomainFirewall, "NetFwRuleAdd", "fwrule-exist error: cant modify the mark of an existing rule (delete and re-create)"},
	{DomainPolicy, "NetPolicerAdd", "pol-exist error: cant modify an existing policer (delete and re-create)"},
	{DomainMirror, "NetMirrorAdd", "mirr-exist error: cant modify an existing mirror (delete and re-create)"},
}

func TestRefusalOfAnItemThatDiffersIsNotAnIdempotentExists(t *testing.T) {
	for _, tc := range differingItemRefusals {
		if isIdempotentExists(errors.New(tc.text)) {
			t.Errorf("%q is read as an item that is already there as it is", tc.text)
		}
		if isIdempotentExists(fmt.Errorf("apply %s: %w", tc.domain, errors.New(tc.text))) {
			t.Errorf("%q, wrapped as the apply loop sees it, is read as an item that is already there as it is", tc.text)
		}
	}
}

// The rollback re-applies the state from before a restore and tolerates an
// item that is already there. An item that is refused because it is there
// with other settings is reported.
func TestRollbackDoesNotSkipAnItemThatDiffers(t *testing.T) {
	for _, tc := range differingItemRefusals {
		t.Run(tc.domain, func(t *testing.T) {
			hooks := newMockHooks()
			preDoc := NewDocument("0.9.8.6-beta", "test-host", TriggerPreRestore)
			preDoc.Domains.Firewall = []cmn.FwRuleMod{{Rule: cmn.FwRuleArg{SrcIP: "2.2.2.2/32", DstIP: "3.3.3.3/32"}}}
			preDoc.Domains.Policy = []cmn.PolMod{{Ident: "pol1"}}
			preDoc.Domains.Mirror = []cmn.MirrGetMod{{Ident: "mirr1"}}
			selected, err := Select([]string{tc.domain})
			if err != nil {
				t.Fatalf("Select: %v", err)
			}
			hooks.failOnNthCall(tc.hook, 1, errors.New(tc.text))

			errs := newTestEngine(hooks, t.TempDir()).rollback(preDoc, selected)
			if !strings.Contains(fmt.Sprint(errs), tc.text) {
				t.Fatalf("rollback errors %v, want the refusal %q among them", errs, tc.text)
			}
		})
	}
}

// A boot restore tolerates an item that is already there. An item that is
// refused because it is there with other settings ends the restore without
// success, and the refusal is in its errors.
func TestBootApplyDoesNotSkipAnItemThatDiffers(t *testing.T) {
	for _, tc := range differingItemRefusals {
		t.Run(tc.domain, func(t *testing.T) {
			hooks := newMockHooks()
			doc := restoreDoc("0.9.8.6-beta")
			if tc.domain == DomainMirror {
				doc.Domains.Mirror = []cmn.MirrGetMod{{Ident: "mirr1"}}
			}
			hooks.failNext(tc.hook, errors.New(tc.text))

			result, err := newTestEngine(hooks, t.TempDir()).Restore(encodeDoc(t, doc), RestoreOptions{Boot: true})
			if err != nil {
				t.Fatalf("Restore: %v", err)
			}
			if result.Result == ResultOK || !strings.Contains(strings.Join(result.Errors, "\n"), tc.text) {
				t.Fatalf("boot restore: result=%q errors=%v, want no success and the refusal %q reported", result.Result, result.Errors, tc.text)
			}
		})
	}
}
