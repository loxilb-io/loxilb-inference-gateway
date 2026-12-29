/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */

package snapshot

import (
	"net"
	"reflect"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

// A document of an earlier release can hold mirrors that an add now refuses.
// The restore succeeds: an RSPAN, which copied packets as a SPAN does, becomes
// one; the kinds that cannot be restored as they were asked for are left out;
// each of these is named in one warning. Every other mirror stays as it is.
func TestRestoreBringsStoredMirrorsToTheSupportedSet(t *testing.T) {
	port := cmn.MirrObj{MirrObjName: "hs1", AttachMent: cmn.MirrAttachPort}
	tunnel := cmn.MirrInfo{MirrPort: "hs0", MirrRip: net.ParseIP("192.0.2.1"), MirrSip: net.ParseIP("192.0.2.2"), MirrTid: 7}
	erspan := tunnel
	erspan.MirrType = cmn.MirrTypeErspan
	stored := []cmn.MirrGetMod{
		{Ident: "m-span", Info: cmn.MirrInfo{MirrPort: "hs0"}, Target: port},
		{Ident: "m-rspan", Info: cmn.MirrInfo{MirrType: cmn.MirrTypeRspan, MirrPort: "hs0"}, Target: port},
		{Ident: "m-erspan", Info: erspan, Target: port},
		{Ident: "m-vlan", Info: cmn.MirrInfo{MirrPort: "hs0", MirrVlan: 100}, Target: port},
		{Ident: "m-rule", Info: cmn.MirrInfo{MirrPort: "hs0"}, Target: cmn.MirrObj{MirrObjName: "rule1", AttachMent: cmn.MirrAttachRule}},
		{Ident: "m-tunnel-fields", Info: tunnel, Target: port},
		{Ident: "m-no-port", Target: port},
	}
	want := map[string]cmn.MirrInfo{
		"m-span":          {MirrPort: "hs0"},
		"m-rspan":         {MirrPort: "hs0"},
		"m-tunnel-fields": tunnel,
		"m-no-port":       {},
	}
	wantWarnings := map[string]string{
		"m-rspan":  "restored as SPAN",
		"m-erspan": "left out",
		"m-vlan":   "left out",
		"m-rule":   "left out",
	}

	for _, mode := range []struct {
		name string
		opts RestoreOptions
	}{
		{"commit", RestoreOptions{Mode: ModeCommit}},
		{"boot", RestoreOptions{Boot: true}},
		{"dry-run", RestoreOptions{Mode: ModeDryRun}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			hooks := newMockHooks()
			doc := restoreDoc("0.9.8.6-beta")
			doc.Domains.Mirror = append([]cmn.MirrGetMod(nil), stored...)
			res, err := newTestEngine(hooks, t.TempDir()).Restore(encodeDoc(t, doc), mode.opts)
			if err != nil {
				t.Fatalf("Restore: %v", err)
			}
			if res.Result != ResultOK || len(res.Errors) != 0 {
				t.Fatalf("result %q, errors %v; want success", res.Result, res.Errors)
			}

			got := map[string]string{}
			for _, w := range res.Warnings {
				for _, m := range stored {
					if strings.HasPrefix(w, `mirror "`+m.Ident+`": `) {
						if _, twice := got[m.Ident]; twice {
							t.Errorf("more than one warning names %s: %v", m.Ident, res.Warnings)
						}
						got[m.Ident] = w
					}
				}
			}
			if len(got) != len(wantWarnings) {
				t.Errorf("mirrors named in warnings: %v; want one each for %v", got, wantWarnings)
			}
			for ident, text := range wantWarnings {
				if !strings.Contains(got[ident], text) {
					t.Errorf("warning for %s: %q; want it to say %q", ident, got[ident], text)
				}
			}

			if mode.opts.isDryRun() {
				return
			}
			live := map[string]cmn.MirrInfo{}
			for _, m := range hooks.mirrors {
				live[m.Ident] = m.Info
				if m.Target != port {
					t.Errorf("target of %s: %+v, want %+v", m.Ident, m.Target, port)
				}
			}
			if !reflect.DeepEqual(live, want) {
				t.Errorf("mirrors after the restore: %+v\nwant: %+v", live, want)
			}
		})
	}
}
