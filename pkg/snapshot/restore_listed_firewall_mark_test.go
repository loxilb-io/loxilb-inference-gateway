/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package snapshot

import (
	"errors"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

// A boot restore skips a firewall rule that is already there. When the rule
// that is there carries another mark than the document's, the restore has
// not reached the document's state and does not report success.
func TestBootRestoreDoesNotReportSuccessWhenASkippedFirewallRuleHasAnotherMark(t *testing.T) {
	rule := cmn.FwRuleArg{SrcIP: "0.0.0.0/0", DstIP: "1.1.1.1/32", DstPortMin: 8000, DstPortMax: 8100, Proto: 6}
	hooks := newMockHooks()
	hooks.fwRules = []cmn.FwRuleMod{{Rule: rule, Opts: cmn.FwOptArg{Allow: true, Mark: 3<<16 | 0x80000000}}}
	doc := restoreDoc("0.9.8.6-beta")
	doc.Domains.Firewall = []cmn.FwRuleMod{{Rule: rule, Opts: cmn.FwOptArg{Allow: true, Mark: 7<<16 | 0x80000000}}}
	hooks.failNext("NetFwRuleAdd", errors.New("fwrule-exists error"))

	result, err := newTestEngine(hooks, t.TempDir()).Restore(encodeDoc(t, doc), RestoreOptions{Boot: true})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if result.Result == ResultOK || !strings.Contains(strings.Join(result.Errors, "\n"), "verify: "+DomainFirewall) {
		t.Fatalf("boot restore: result=%q errors=%v, want no success and the firewall verify among the errors", result.Result, result.Errors)
	}
}
