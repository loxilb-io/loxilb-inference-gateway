package loxinlp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
	opt "github.com/loxilb-io/loxilb/options"
	"github.com/loxilb-io/loxilb/pkg/snapshot"
)

func TestMCPConfig3LegacyBootFallbackSuppressesProtectedCohort(t *testing.T) {
	priorHooks, priorPath, priorProtected, priorBoot := hooks, opt.Opts.ConfigPath, bootMCPProtectedListeners, snapshot.BootRestoreStateGet()
	t.Cleanup(func() {
		hooks, opt.Opts.ConfigPath, bootMCPProtectedListeners = priorHooks, priorPath, priorProtected
		snapshot.RecordBootRestoreState(priorBoot)
	})
	for _, test := range []struct {
		name         string
		fromSnapshot bool
	}{{"local-legacy-policy", false}, {"plain-legacy-alias-after-failed-snapshot", true}} {
		for _, reverse := range []bool{false, true} {
			t.Run(test.name+map[bool]string{false: "/forward", true: "/reverse"}[reverse], func(t *testing.T) {
				stub := &refusingLbHook{}
				hooks, opt.Opts.ConfigPath = stub, t.TempDir()
				snapshot.RecordBootRestoreState(snapshot.BootRestoreState{Profile: "compat", LegacyFallback: test.fromSnapshot, Succeeded: true})
				protected := cmn.LbServiceArg{Id: "protected", ServIP: "192.0.2.10", ServPort: 8443, Proto: "tcp",
					Mode: cmn.LBModeFullProxy, MCPProtocolVersion: cmn.MCPManagedProtocolVersion, MCPProfile: "fixture"}
				plain := protected
				plain.Id, plain.MCPProfile, plain.MCPProtocolVersion = "plain", "", ""
				unrelated := plain
				unrelated.Id, unrelated.ServPort = "unrelated", 8444
				rules := []cmn.LbRuleMod{{Serv: plain}, {Serv: protected}, {Serv: unrelated}}
				bootMCPProtectedListeners = nil
				if test.fromSnapshot {
					bootMCPProtectedListeners = snapshot.ProtectedMCPListeners([]cmn.LbRuleMod{{Serv: protected}})
					rules = []cmn.LbRuleMod{{Serv: plain}, {Serv: unrelated}}
				}
				if reverse {
					slices.Reverse(rules)
				}
				raw, err := json.Marshal(map[string][]cmn.LbRuleMod{"lbAttr": rules})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(opt.Opts.ConfigPath, "lbconfig.txt"), raw, 0600); err != nil {
					t.Fatal(err)
				}
				if applyLoadBalancerConfig() || len(stub.seen) != 1 || stub.seen[0].Serv.Id != "unrelated" || !stub.seen[0].Serv.BootReplay {
					t.Fatalf("protected listener had a replay attempt: calls=%d", len(stub.seen))
				}
				state := snapshot.BootRestoreStateGet()
				if state.Succeeded || !state.Degraded || !slices.Equal(state.Reasons, []string{`loadbalancer listener "192.0.2.10|8443|tcp": not yet available`}) {
					t.Fatalf("unexpected boot readiness state: %+v", state)
				}
			})
		}
	}
}
