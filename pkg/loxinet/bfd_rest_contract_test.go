/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package loxinet

import (
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/go-openapi/runtime"
	"github.com/loxilb-io/loxilb/api/models"
	"github.com/loxilb-io/loxilb/api/restapi/handler"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
	cmn "github.com/loxilb-io/loxilb/common"
	bfd "github.com/loxilb-io/loxilb/pkg/proto"
)

// bfdRESTFixture wires the BFD POST handler to a real session table through
// the API hook, as the gateway runs it. Every session stays silent behind the
// initial-sync gate, and is removed when the test ends.
func bfdRESTFixture(t *testing.T) *CIStateH {
	t.Helper()
	ch := &CIStateH{SpawnKa: true, Bs: newBFDTable(), ClusterMap: map[string]*ClusterInstance{cmn.CIDefault: {}}, initSync: make(chan struct{})}
	prevHas, prevHooks := mh.has, handler.ApiHooks
	mh.has, handler.ApiHooks = ch, &NetAPIStruct{}
	t.Cleanup(func() {
		rows, _ := ch.Bs.BFDGet()
		for _, r := range rows {
			if err := ch.Bs.BFDDeleteRemote(bfd.ConfigArgs{RemoteIP: r.RemoteIP.String()}); err != nil {
				t.Errorf("remove session %s: %v", r.RemoteIP, err)
			}
		}
		mh.has, handler.ApiHooks = prevHas, prevHooks
	})
	return ch
}

// newBFDTable returns an empty session table without the UDP listener that
// bfd.StructNew starts and never stops. The map's element type is not
// exported, so the map is made through reflect.
func newBFDTable() *bfd.Struct {
	bs := new(bfd.Struct)
	m := reflect.ValueOf(bs).Elem().FieldByName("BFDSessMap")
	m.Set(reflect.MakeMap(m.Type()))
	return bs
}

func postBFDSession(e models.BfdEntry) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/netlox/v1/config/bfd", nil)
	rec := httptest.NewRecorder()
	handler.ConfigPostBFDSession(operations.PostConfigBfdParams{HTTPRequest: req, Attr: &e}, nil).WriteResponse(rec, runtime.JSONProducer())
	return rec
}

// An update of an existing session that omits sourceIp keeps the stored
// source and applies the other fields, through the REST handler and
// CIBFDSessionAdd as a client reaches them.
func TestBFDRESTUpdateWithoutSourceKeepsIt(t *testing.T) {
	ch := bfdRESTFixture(t)
	if rec := postBFDSession(models.BfdEntry{Instance: cmn.CIDefault, RemoteIP: "127.0.0.2", SourceIP: "127.0.0.1", Interval: 200000, RetryCount: 3}); rec.Code != http.StatusOK {
		t.Fatalf("create: status %d: %s", rec.Code, rec.Body.String())
	}
	rec := postBFDSession(models.BfdEntry{Instance: cmn.CIDefault, RemoteIP: "127.0.0.2", Interval: 300000, RetryCount: 3})
	if rec.Code != http.StatusOK {
		t.Fatalf("update without sourceIp: status %d, want 200: %s", rec.Code, rec.Body.String())
	}
	rows, err := ch.Bs.BFDGet()
	if err != nil || len(rows) != 1 || rows[0].Interval != 300000 || !rows[0].SourceIP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("after the update: %+v %v; want one session, interval 300000, source 127.0.0.1", rows, err)
	}
}

// An interval below the floor is the caller's error: 400, and the body names
// the field and the bound. Nothing is stored.
func TestBFDRESTIntervalBelowFloorNamesTheField(t *testing.T) {
	ch := bfdRESTFixture(t)
	rec := postBFDSession(models.BfdEntry{Instance: cmn.CIDefault, RemoteIP: "127.0.0.3", SourceIP: "127.0.0.1", Interval: bfd.BFDMinSysTXIntervalUs - 1, RetryCount: 3})
	body := rec.Body.String()
	if rec.Code != http.StatusBadRequest || !strings.Contains(body, "interval") || !strings.Contains(body, strconv.Itoa(bfd.BFDMinSysTXIntervalUs)) {
		t.Fatalf("status %d, body %s; want 400 naming interval and %d", rec.Code, body, bfd.BFDMinSysTXIntervalUs)
	}
	if rows, _ := ch.Bs.BFDGet(); len(rows) != 0 {
		t.Fatalf("a refused add stored %+v", rows)
	}
}

// With no session yet, an add without sourceIp is the caller's error: 400,
// and the body names the field and says what a new session needs. Nothing is
// stored or started.
func TestBFDRESTNewSessionWithoutSourceNamesTheField(t *testing.T) {
	ch := bfdRESTFixture(t)
	ch.SpawnKa = false
	rec := postBFDSession(models.BfdEntry{Instance: cmn.CIDefault, RemoteIP: "127.0.0.4", Interval: 200000, RetryCount: 3})
	body, want := rec.Body.String(), "a new bfd session of instance "+cmn.CIDefault+" needs a sourceIp"
	if rec.Code != http.StatusBadRequest || !strings.Contains(body, `"sourceIp"`) || !strings.Contains(body, want) {
		t.Fatalf("status %d, body %s; want 400 naming sourceIp and %q", rec.Code, body, want)
	}
	if rows, _ := ch.Bs.BFDGet(); len(rows) != 0 || ch.SpawnKa {
		t.Fatalf("a refused add stored %+v, keepalive started %v", rows, ch.SpawnKa)
	}
}
