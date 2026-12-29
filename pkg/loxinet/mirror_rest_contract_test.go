/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package loxinet

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-openapi/runtime"
	"github.com/go-openapi/runtime/middleware"
	"github.com/go-openapi/strfmt"
	"github.com/loxilb-io/loxilb/api/restapi/handler"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
	cmn "github.com/loxilb-io/loxilb/common"
)

// mirrorRESTFixture wires the mirror POST handler to a real mirror table
// through the API hook, as the gateway runs it. The zone has no port, so no
// datapath work is sent.
func mirrorRESTFixture(t *testing.T) *MirrH {
	t.Helper()
	zone := &Zone{Ports: PortInit()}
	zone.Mirrs = MirrInit(zone)
	prevZone, prevHooks := mh.zr, handler.ApiHooks
	mh.zr, handler.ApiHooks = zone, &NetAPIStruct{}
	t.Cleanup(func() { mh.zr, handler.ApiHooks = prevZone, prevHooks })
	return zone.Mirrs
}

// postMirror sends a body through the request binding and, if that accepts
// it, the handler: the two steps of the running server.
func postMirror(body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/netlox/v1/config/mirror", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	params := operations.NewPostConfigMirrorParams()
	route := &middleware.MatchedRoute{}
	route.Consumer, route.Formats = runtime.JSONConsumer(), strfmt.Default
	if err := params.BindRequest(req, route); err != nil {
		handler.ServeAPIError(rec, req, err)
		return rec
	}
	handler.ConfigPostMirror(params, nil).WriteResponse(rec, runtime.JSONProducer())
	return rec
}

func mirrorBody(info string) string {
	return `{"mirrorIdent":"m1","mirrorInfo":` + info + `,"targetObject":{"attachment":1,"mirrObjName":"hs1"}}`
}

// A field that asks for a tagged or tunnelled copy is refused with a 400 that
// names it, and nothing is stored.
func TestMirrorRESTRefusesUnsupportedFields(t *testing.T) {
	for _, tc := range []struct{ name, info, field string }{
		{"vlan", `{"type":0,"port":"hs0","vlan":100}`, "mirrorInfo.vlan"},
		{"remoteIP", `{"type":0,"port":"hs0","remoteIP":"192.0.2.1"}`, "mirrorInfo.remoteIP"},
		{"remoteIP-not-an-address", `{"type":0,"port":"hs0","remoteIP":"collector"}`, "mirrorInfo.remoteIP"},
		{"sourceIP", `{"type":0,"port":"hs0","sourceIP":"192.0.2.2"}`, "mirrorInfo.sourceIP"},
		{"tunnelID", `{"type":0,"port":"hs0","tunnelID":7}`, "mirrorInfo.tunnelID"},
		{"tunnelID-past-32-bits", `{"type":0,"port":"hs0","tunnelID":4294967296}`, "mirrorInfo.tunnelID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mirrors := mirrorRESTFixture(t)
			rec := postMirror(mirrorBody(tc.info))
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"`+tc.field+`"`) {
				t.Errorf("status %d, body %s; want 400 with the field %s", rec.Code, rec.Body.String(), tc.field)
			}
			if len(mirrors.MirrMap) != 0 {
				t.Errorf("a refused POST stored %d mirror(s)", len(mirrors.MirrMap))
			}
		})
	}
}

// A SPAN attached to a port is created, also when the unsupported fields are
// sent with their empty values, and also when its ports do not exist yet.
func TestMirrorRESTCreatesAPortSpan(t *testing.T) {
	for _, tc := range []struct{ name, info string }{
		{"port-only", `{"port":"hs0"}`},
		{"explicit-empty-values", `{"type":0,"port":"hs0","vlan":0,"remoteIP":"","sourceIP":"","tunnelID":0}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mirrors := mirrorRESTFixture(t)
			if rec := postMirror(mirrorBody(tc.info)); rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			rows, err := mirrors.MirrGet()
			if err != nil || len(rows) != 1 {
				t.Fatalf("stored %+v, %v; want one mirror", rows, err)
			}
			want := cmn.MirrObj{MirrObjName: "hs1", AttachMent: cmn.MirrAttachPort}
			if rows[0].Ident != "m1" || rows[0].Info.MirrType != cmn.MirrTypeSpan || rows[0].Info.MirrPort != "hs0" || rows[0].Target != want {
				t.Fatalf("stored %+v; want the SPAN m1 from hs1 to hs0", rows[0])
			}
		})
	}
}

// The add itself refuses the kinds the datapath cannot program, whoever calls
// it, as the caller's error and with nothing stored.
func TestMirrorAddRefusesUnsupportedKinds(t *testing.T) {
	port := cmn.MirrObj{MirrObjName: "hs1", AttachMent: cmn.MirrAttachPort}
	for _, tc := range []struct {
		name, field string
		info        cmn.MirrInfo
		target      cmn.MirrObj
	}{
		{"rspan", "mirrorInfo.type", cmn.MirrInfo{MirrType: cmn.MirrTypeRspan, MirrPort: "hs0"}, port},
		{"erspan", "mirrorInfo.type", cmn.MirrInfo{MirrType: cmn.MirrTypeErspan, MirrPort: "hs0", MirrTid: 7,
			MirrRip: net.ParseIP("192.0.2.1"), MirrSip: net.ParseIP("192.0.2.2")}, port},
		{"erspan-without-addresses", "mirrorInfo.type", cmn.MirrInfo{MirrType: cmn.MirrTypeErspan, MirrPort: "hs0", MirrTid: 7}, port},
		{"vlan", "mirrorInfo.vlan", cmn.MirrInfo{MirrPort: "hs0", MirrVlan: 100}, port},
		{"rule", "targetObject.attachment", cmn.MirrInfo{MirrPort: "hs0"}, cmn.MirrObj{MirrObjName: "rule1", AttachMent: cmn.MirrAttachRule}},
		{"no-attachment", "targetObject.attachment", cmn.MirrInfo{MirrPort: "hs0"}, cmn.MirrObj{MirrObjName: "hs1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mirrors := mirrorRESTFixture(t)
			_, err := mirrors.MirrAdd("m1", tc.info, tc.target)
			var refusal *cmn.ValidationError
			if !errors.As(err, &refusal) || refusal.Field != tc.field {
				t.Errorf("add answered %v; want a validation error on %s", err, tc.field)
			}
			if len(mirrors.MirrMap) != 0 {
				t.Errorf("a refused add stored %d mirror(s)", len(mirrors.MirrMap))
			}
		})
	}
}

// A saved configuration can hold a SPAN with fields that have no effect, or
// without a destination port. The add takes them, so a restore does not fail.
func TestMirrorAddTakesAStoredSpan(t *testing.T) {
	for name, info := range map[string]cmn.MirrInfo{
		"tunnel-fields": {MirrPort: "hs0", MirrRip: net.ParseIP("192.0.2.1"), MirrSip: net.ParseIP("192.0.2.2"), MirrTid: 7},
		"no-port":       {},
	} {
		t.Run(name, func(t *testing.T) {
			mirrors := mirrorRESTFixture(t)
			if _, err := mirrors.MirrAdd("m1", info, cmn.MirrObj{MirrObjName: "hs1", AttachMent: cmn.MirrAttachPort}); err != nil {
				t.Fatalf("add: %v", err)
			}
		})
	}
}
